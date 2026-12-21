#include <linux/blk_types.h>

// fix incorrect compat test results
int dummy = REQ_OP_WRITE_ZEROES;