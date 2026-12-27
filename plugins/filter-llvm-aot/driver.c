/* Private, same-build compiler process. The daemon never maps libLLVM. */
#include "backend.h"
#include <llvm-c/Target.h>
#include <stdio.h>
#include <string.h>

/* The emitter indexes previously generated values and falls through to the
 * next basic block for all non-terminators. Check both before calling LLVM. */
static int
valid_program(const struct f_opt_ir *ir)
{
  int defined[BIRD_FC_SLOTS] = {};
  for (uint32_t pos = 0; pos < ir->count; pos++)
  {
    struct bird_fc_insn op = ir->code[pos];
    if (op.op == FC_READ)
    {
      /* Probe selectors and bitmap offsets do not refer to result slots. */
      if (op.left > FC_PROBE_FIRST || op.right >= 64) return 0;
    }
    else if (op.left >= ir->count || op.right >= ir->count)
      return 0;
    switch (op.op)
    {
    case FC_STORE:
      if (!defined[op.left] || op.imm >= BIRD_FC_LOCALS || pos + 1 == ir->count) return 0;
      continue;
    case FC_LOCAL:
      if (op.imm >= BIRD_FC_LOCALS) return 0;
      break;
    case FC_REPEAT:
      if (!op.imm || op.imm >= pos || ir->code[op.imm].op != FC_READ) return 0;
      continue;
    case FC_DIV_CONST:
      if (!op.imm || !defined[op.left]) return 0;
      break;
    case FC_PAIR_ASN:
      if (!defined[op.left]) return 0;
      break;
    case FC_STEP:
    case FC_RETURN:
      continue;
    case FC_BRANCH:
      if (!defined[op.left] || op.imm >= ir->count || op.imm <= pos || op.right <= pos)
        return 0;
      continue;
    case FC_IMM:
    case FC_READ:
      break;
    case FC_NOT:
    case FC_COPY:
      if (!defined[op.left]) return 0;
      break;
    case FC_EQ: case FC_NE: case FC_LT: case FC_LE:
    case FC_ADD: case FC_SUB: case FC_MUL:
      if (!defined[op.left] || !defined[op.right]) return 0;
      break;
    default:
      return 0;
    }
    if (pos + 1 == ir->count) return 0;
    defined[pos] = 1;
  }
  return 1;
}

int
main(int argc, char **argv)
{
  if (argc != 5 || (strcmp(argv[1], "default<O2>") && strcmp(argv[1], "default<O3>")))
    return 2;
  struct bird_fc_insn code[BIRD_FC_SLOTS];
  FILE *stream = fopen(argv[3], "rb");
  if (!stream) return 1;
  size_t bytes = fread(code, 1, sizeof(code), stream);
  int valid = bytes && !(bytes % sizeof(*code)) && !ferror(stream);
  if (valid && (bytes == sizeof(code)))
    valid = fgetc(stream) == EOF && !ferror(stream);
  fclose(stream);
  struct backend backend = { .pipeline = argv[1] };
  struct f_opt_ir ir = { sizeof(ir), bytes / sizeof(*code), code, argv[2] };
  if (!valid || !valid_program(&ir)) return 2;
  if (LLVMInitializeNativeTarget() || LLVMInitializeNativeAsmPrinter()) return 1;
  return !!emit_object(&backend, &ir, argv[4]);
}
