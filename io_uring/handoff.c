// SPDX-License-Identifier: GPL-2.0
/*
 * Inline issue handoff: if an inline issue blocks, the submitter's identity
 * moves to an idle io-wq worker which returns to userspace as the submitter,
 * while the submitter finishes the request as the worker.
 *
 * Copyright (C) 2026 Jens Axboe
 */
#include <linux/kernel.h>
#include <linux/errno.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sched/signal.h>
#include <linux/sched/task_stack.h>
#include <linux/signal.h>
#include <linux/task_work.h>
#include <linux/thread_handoff.h>
#include <linux/io_uring.h>
#include <linux/blkdev.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <asm/syscall.h>
#include <trace/events/io_uring.h>

#include "io_uring.h"
#include "io-wq.h"
#include "opdef.h"
#include "tctx.h"
#include "tw.h"
#include "wait.h"
#include "handoff.h"

int sysctl_io_uring_handoff __read_mostly = 1;

/* IOPOLL/SQPOLL issue differently, SQ_REWIND can't resume mid-batch */
#define IO_HANDOFF_SETUP_EXCLUDE (IORING_SETUP_IOPOLL | IORING_SETUP_SQPOLL | \
				  IORING_SETUP_SQ_REWIND | IORING_SETUP_NO_HANDOFF)

static long io_handoff_resume(void);

/* fork a spare worker upfront, so the first blockable issue has a target */
void io_handoff_prime(struct io_uring_task *tctx, struct io_ring_ctx *ctx)
{
	if (!sysctl_io_uring_handoff || !tctx->io_wq)
		return;
	if (ctx->flags & IO_HANDOFF_SETUP_EXCLUDE)
		return;
	io_wq_handoff_spare(tctx->io_wq, true, true);
}

/*
 * Blocking inline issues run with an io-wq worker's signal mask, a request
 * shouldn't fail with -EINTR because the submitter has a timer.
 */
static void io_handoff_block_signals(struct io_handoff *ho)
{
	sigset_t mask;

	if (ho->sigsaved)
		return;
	ho->sigsaved = true;
	ho->sigmask = current->blocked;
	siginitsetinv(&mask, sigmask(SIGKILL) | sigmask(SIGSTOP));
	set_current_blocked(&mask);
}

void __io_handoff_restore_signals(struct io_handoff *ho)
{
	ho->sigsaved = false;
	set_current_blocked(&ho->sigmask);
}

/* have a worker ready to take over, the claim at block time decides */
static bool io_handoff_spare(struct io_uring_task *tctx, struct io_kiocb *req)
{
	if (io_wq_handoff_spare(tctx->io_wq, !io_req_unbound(req), false))
		return true;
	trace_io_uring_handoff_fail(req, "spare");
	return false;
}

/*
 * Can @req be issued inline in blocking mode, and hand off if it blocks. The
 * submit and the issue side both ask, REQ_F_HANDOFF caches what won't change.
 */
bool io_handoff_possible(struct io_kiocb *req)
{
	const struct io_issue_def *def = &io_issue_defs[req->opcode];
	struct io_ring_ctx *ctx = req->ctx;
	struct io_uring_task *tctx = current->io_uring;

	if (!sysctl_io_uring_handoff || !def->blockable)
		return false;
	/*
	 * One handoff per submission, the promoted task punts what is left of
	 * it: at depth, parallel workers beat a hop per blocking request.
	 */
	if (tctx->handoff.src) {
		trace_io_uring_handoff_fail(req, "chain");
		return false;
	}
	/*
	 * An opcode that blocked here before, with blocking work of this ring
	 * still in flight: the inline issue would only add a hop, punt it.
	 * Nothing in flight is the latency bound case, that one hands off.
	 */
	if (test_bit(req->opcode, ctx->handoff_blocks) &&
	    atomic_read(&ctx->blocking_inflight)) {
		trace_io_uring_handoff_fail(req, "depth");
		return false;
	}
	if (req->flags & REQ_F_HANDOFF)
		return io_handoff_spare(tctx, req);
	/* nonblocking semantics were asked for, -EAGAIN is the answer */
	if (req->flags & REQ_F_NOWAIT)
		return false;
	if (ctx->flags & IO_HANDOFF_SETUP_EXCLUDE) {
		trace_io_uring_handoff_fail(req, "ring");
		return false;
	}
	/* pollable files keep the nonblocking issue + poll retry path */
	if (io_file_can_poll(req)) {
		trace_io_uring_handoff_fail(req, "poll");
		return false;
	}
	/* FMODE_NOWAIT files have a working nonblocking path, keep using it */
	if ((def->pollin || def->pollout) && req->file &&
	    (req->file->f_mode & FMODE_NOWAIT)) {
		trace_io_uring_handoff_fail(req, "nowait-file");
		return false;
	}
	if (!tctx->io_wq)
		return false;
	if (!io_handoff_spare(tctx, req))
		return false;
	/* the sync switch doesn't move the identity */
	if (sysctl_io_uring_handoff == IO_URING_HANDOFF_IDENTITY &&
	    !thread_handoff_allowed()) {
		trace_io_uring_handoff_fail(req, "task");
		return false;
	}
	/* the SQ head is published while we may still be running */
	if (io_req_sqe_copy(req, IO_URING_F_INLINE)) {
		trace_io_uring_handoff_fail(req, "sqe");
		return false;
	}
	io_req_set_flags(req, REQ_F_HANDOFF);
	return true;
}

/*
 * Arm a handoff for the inline issue of @req. Until io_handoff_end() the issue
 * runs like on io-wq, neither normal signals nor task_work interrupt it.
 */
bool __io_handoff_begin(struct io_kiocb *req)
{
	struct io_handoff *ho = &current->io_uring->handoff;

	if (sysctl_io_uring_handoff != IO_URING_HANDOFF_IDENTITY)
		return false;
	if (!io_handoff_possible(req))
		return false;
	/* would interrupt the issue right away, and can't be handled here */
	if (task_sigpending(current)) {
		trace_io_uring_handoff_fail(req, "signal");
		return false;
	}

	ho->req = req;
	io_handoff_block_signals(ho);
	current->flags |= PF_IO_HANDOFF;
	/* already queued task_work gets picked up by io_handoff_end() too */
	if (test_thread_flag(TIF_NOTIFY_SIGNAL))
		clear_notify_signal();
	return true;
}

/* Returns true if the identity got handed off during the issue */
bool io_handoff_end(void)
{
	current->flags &= ~PF_IO_HANDOFF;
	/* pairs with io_wq_task_work_add(), notify for work queued meanwhile */
	smp_mb();
	if (task_work_pending(current))
		set_notify_signal(current);

	/* a handoff made a worker of us */
	return current->flags & PF_IO_WORKER;
}

/* close our part of the batch and drop uring_lock for the promoted task */
static void io_handoff_release_ring(struct io_ring_ctx *ctx,
				    struct io_handoff *ho)
	__releases(&ctx->uring_lock)
{
	lockdep_assert_held(&ctx->uring_lock);

	ho->consumed = io_submit_sqes_abandon(ctx);
	mutex_unlock(&ctx->uring_lock);
}

/* move the outstanding tctx task refs to @dst, see io_put_task() */
static void io_handoff_task_refs(struct io_uring_task *tctx,
				 struct task_struct *dst)
{
	unsigned int nr;

	raw_spin_lock(&tctx->task_ref_lock);
	nr = percpu_counter_sum(&tctx->inflight);
	refcount_add(nr, &dst->usage);
	WRITE_ONCE(tctx->task, dst);
	raw_spin_unlock(&tctx->task_ref_lock);

	/* dropped by the promoted task */
	tctx->handoff.src_refs = nr;
}

/* task_work queued on @src that belongs with the identity goes along */
static void io_handoff_move_tw(struct task_struct *src, struct task_struct *dst,
			       struct callback_head *cb)
{
	/* io_wq_task_work_add_follow() looks at the task again after adding */
	smp_mb();
	if (task_work_cancel(src, cb))
		WARN_ON_ONCE(task_work_add(dst, cb, TWA_SIGNAL));
}

/* Move the io_uring task state from @src to @dst */
static void io_handoff_move_tctx(struct io_uring_task *tctx,
				 struct task_struct *src,
				 struct task_struct *dst)
{
	struct io_tctx_node *node;

	io_handoff_task_refs(tctx, dst);

	dst->io_uring = tctx;
	src->io_uring = NULL;
	dst->io_uring_restrict = src->io_uring_restrict;
	src->io_uring_restrict = NULL;

	list_for_each_entry(node, &tctx->node_list, tctx_link) {
		struct io_ring_ctx *ctx = node->ctx;

		if (READ_ONCE(ctx->submitter_task) == src) {
			get_task_struct(dst);
			WRITE_ONCE(ctx->submitter_task, dst);
			put_task_struct(src);
			io_handoff_move_tw(src, dst, &ctx->poll_wq_task_work);
		}
	}

	io_handoff_move_tw(src, dst, &tctx->task_work);
}

/*
 * Called from sched_submit_work() when a task blocks inside an inline issue,
 * hand our identity to an idle worker. Can't block, uring_lock is held.
 */
void io_uring_task_sleeping(struct task_struct *tsk)
{
	struct io_uring_task *tctx = tsk->io_uring;
	struct io_handoff *ho = &tctx->handoff;
	struct io_kiocb *req = ho->req;
	struct io_ring_ctx *ctx = req->ctx;
	struct task_struct *dst;

	/* the issue path is touching state that needs the ring lock held */
	if (ctx->submit_lock_depth) {
		trace_io_uring_handoff_fail(req, "lock");
		return;
	}
	if (!thread_handoff_prepare()) {
		trace_io_uring_handoff_fail(req, "prepare");
		return;
	}

	/* don't let the woken worker preempt us before we've committed */
	preempt_disable();
	dst = io_wq_handoff_claim(tctx->io_wq, !io_req_unbound(req),
				  io_handoff_resume);
	if (!dst) {
		preempt_enable();
		thread_handoff_unmark(tsk);
		trace_io_uring_handoff_fail(req, "worker");
		return;
	}

	/* committed, @req is ours as the worker from here on */
	ho->src = tsk;
	thread_handoff_stats_take(&ho->stats);
	trace_io_uring_handoff(req, dst);

	/* this opcode blocks on this ring, and it's in flight from here on */
	__set_bit(req->opcode, ctx->handoff_blocks);
	io_req_set_blocking(req);

	io_handoff_release_ring(ctx, ho);
	io_handoff_move_tctx(tctx, tsk, dst);
	io_wq_handoff_commit(dst);

	/* do what sched_submit_work() would have done for an io-wq worker */
	io_wq_worker_sleeping(tsk);
	preempt_enable();
}

/* runs on the promoted task, finishes io_uring_enter() for the submitter */
static long io_handoff_resume(void)
{
	struct io_handoff *ho = &current->io_uring->handoff;
	struct io_ring_ctx *ctx = ho->file->private_data;
	struct task_struct *src = ho->src;
	long ret;

	/* become the submitter, @src is a plain worker after that */
	ret = thread_handoff_finish(src, &ho->stats);
	io_wq_handoff_finished(src);
	put_task_struct_many(src, ho->src_refs);
	if (unlikely(ret)) {
		/*
		 * No task can return to userspace as the submitter now. Kill
		 * the process, unless exit or exec is doing that to us already.
		 */
		if (!fatal_signal_pending(current))
			force_sig(SIGKILL);
		goto out;
	}

	trace_io_uring_handoff_resume(ctx, ho->req, task_pid_nr(src),
				      ho->consumed, ho->to_submit);

	/* flush what the blocked batch left behind, then submit the rest */
	io_run_task_work();
	mutex_lock(&ctx->uring_lock);
	io_submit_flush_completions(ctx);
	if (ho->consumed < ho->to_submit) {
		ret = io_submit_sqes(ctx, ho->to_submit - ho->consumed);
		if (ret > 0)
			ho->consumed += ret;
	}
	/* the identity came with the mask the blocking issue ran under */
	io_handoff_submit_end();
	mutex_unlock(&ctx->uring_lock);

	/* like io_uring_enter(), what the wait returns isn't passed on */
	ret = ho->consumed;
	if (ret == ho->to_submit && (ho->flags & IORING_ENTER_GETEVENTS))
		io_cqring_wait(ctx, ho->min_complete, ho->flags, ho->argp,
			       ho->argsz, false);
out:
	ho->src = NULL;
	if (!(ho->flags & IORING_ENTER_REGISTERED_RING))
		fput(ho->file);

	syscall_set_return_value(current, task_pt_regs(current),
				 ret < 0 ? ret : 0, ret);
	return ret;
}
