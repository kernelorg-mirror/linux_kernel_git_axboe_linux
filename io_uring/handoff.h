/* SPDX-License-Identifier: GPL-2.0 */
#ifndef IOU_HANDOFF_H
#define IOU_HANDOFF_H

#include <linux/io_uring_types.h>
#include "opdef.h"

#ifdef CONFIG_THREAD_HANDOFF
extern int sysctl_io_uring_handoff;

bool io_handoff_possible(struct io_kiocb *req);
bool __io_handoff_begin(struct io_kiocb *req);
bool io_handoff_end(void);
void io_handoff_prime(struct io_uring_task *tctx, struct io_ring_ctx *ctx);
void __io_handoff_restore_signals(struct io_handoff *ho);

/* stash the io_uring_enter() arguments, a promoted task resumes it with them */
static inline void io_handoff_enter(struct file *file, u32 to_submit,
				    u32 min_complete, u32 flags,
				    const void __user *argp, size_t argsz)
{
	struct io_handoff *ho = &current->io_uring->handoff;

	ho->file = file;
	ho->to_submit = to_submit;
	ho->min_complete = min_complete;
	ho->flags = flags;
	ho->argp = argp;
	ho->argsz = argsz;
}

/* a submit call is done issuing, restore the signal mask if we changed it */
static inline void io_handoff_submit_end(void)
{
	struct io_handoff *ho = &current->io_uring->handoff;

	if (unlikely(ho->sigsaved))
		__io_handoff_restore_signals(ho);
}

/* if true, a handoff is armed for the issue. Pair with io_handoff_end() */
static inline bool io_handoff_begin(struct io_kiocb *req,
				    const struct io_issue_def *def,
				    unsigned int issue_flags)
{
	if (!(issue_flags & IO_URING_F_INLINE) || !def->blockable)
		return false;
	return __io_handoff_begin(req);
}
#else
static inline void io_handoff_enter(struct file *file, u32 to_submit,
				    u32 min_complete, u32 flags,
				    const void __user *argp, size_t argsz)
{
}
static inline void io_handoff_submit_end(void)
{
}
static inline bool io_handoff_begin(struct io_kiocb *req,
				    const struct io_issue_def *def,
				    unsigned int issue_flags)
{
	return false;
}
static inline bool io_handoff_end(void)
{
	return false;
}
static inline bool io_handoff_possible(struct io_kiocb *req)
{
	return false;
}
static inline void io_handoff_prime(struct io_uring_task *tctx,
				    struct io_ring_ctx *ctx)
{
}
#endif

#endif
