#ifndef BSR_HANDLER_H
#define BSR_HANDLER_H

/* Internal, side-effect-free bsradm query. Older utilities reject this option
 * before executing a command. Query failure falls back to the existing call.
 * Keep results below 128: the Windows helper transport returns a signed byte. */
#define BSR_HANDLER_QUERY_PREFIX "--check-handler="
#define BSR_HANDLER_UNREGISTERED 100
#define BSR_HANDLER_REGISTERED 101

#endif
