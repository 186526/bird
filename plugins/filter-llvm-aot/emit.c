/* Lower scalar slots to LLVM SSA. All daemon addresses are call arguments. */
#include "backend.h"
#include <llvm-c/Analysis.h>
#include <llvm-c/Transforms/PassBuilder.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct emitter {
  LLVMContextRef context;
  LLVMModuleRef module;
  LLVMBuilderRef builder;
  LLVMTypeRef word, wide, ptr, read_type, probe_type, eval_type;
  LLVMValueRef eval;
  LLVMValueRef steps;
  const struct f_opt_ir *ir;
};

static LLVMValueRef
word(struct emitter *gen, uint32_t number)
{
  return LLVMConstInt(gen->word, number, 0);
}

static LLVMBasicBlockRef
block(struct emitter *gen, LLVMValueRef fn, const char *name)
{
  return LLVMAppendBasicBlockInContext(gen->context, fn, name);
}

static LLVMValueRef
arithmetic(struct emitter *gen, uint32_t op, LLVMValueRef left, LLVMValueRef right)
{
  LLVMBuilderRef builder = gen->builder;
  LLVMIntPredicate relation;
  switch (op)
  {
  case FC_ADD: return LLVMBuildAdd(builder, left, right, "add");
  case FC_SUB: return LLVMBuildSub(builder, left, right, "sub");
  case FC_MUL: return LLVMBuildMul(builder, left, right, "mul");
  case FC_NE: relation = LLVMIntNE; break;
  case FC_LT: relation = LLVMIntULT; break;
  case FC_LE: relation = LLVMIntULE; break;
  case FC_NOT: right = word(gen, 0); relation = LLVMIntEQ; break;
  default: relation = LLVMIntEQ; break;
  }
  LLVMValueRef cmp = LLVMBuildICmp(builder, relation, left, right, "cmp");
  return LLVMBuildZExt(builder, cmp, gen->word, "bool");
}

/* Only the private object format packs an instruction count with the verdict.
 * The plugin removes the count before crossing the public ABI. */
static void
emit_result(struct emitter *gen, LLVMValueRef result)
{
  if (gen->steps)
  {
    LLVMValueRef steps = LLVMBuildLoad2(gen->builder, gen->word, gen->steps, "count");
    LLVMValueRef high = LLVMBuildShl(gen->builder, steps, word(gen, 8), "high");
    result = LLVMBuildOr(gen->builder, high, result, "profiled");
  }
  LLVMBuildRet(gen->builder, result);
}

static LLVMValueRef
emit_first_asn(struct emitter *gen, LLVMValueRef raw)
{
  /* Only a nonempty AS_SEQUENCE exposes a first ASN. The host supplies
   * a zero header for an absent attribute or a truncated segment. */
  LLVMBuilderRef builder = gen->builder;
  LLVMValueRef header = LLVMBuildLShr(builder, raw, LLVMConstInt(gen->wide, 32, 0), "header");
  LLVMValueRef type = LLVMBuildLShr(builder, header, LLVMConstInt(gen->wide, 8, 0), "type");
  LLVMValueRef size = LLVMBuildAnd(builder, header, LLVMConstInt(gen->wide, 255, 0), "size");
  LLVMValueRef sequence = LLVMBuildICmp(builder, LLVMIntEQ, type, LLVMConstInt(gen->wide, 2, 0), "seq");
  LLVMValueRef nonempty = LLVMBuildICmp(builder, LLVMIntNE, size, LLVMConstNull(gen->wide), "nonempty");
  LLVMValueRef valid = LLVMBuildAnd(builder, sequence, nonempty, "valid");
  LLVMValueRef asn = LLVMBuildTrunc(builder, raw, gen->word, "asn");
  return LLVMBuildSelect(builder, valid, asn, word(gen, 0), "first");
}

static LLVMValueRef
emit_read(struct emitter *gen, struct bird_fc_insn op, LLVMValueRef *args)
{
  LLVMBuilderRef builder = gen->builder;
  LLVMValueRef read = LLVMGetParam(gen->eval, 1);
  if (op.left == FC_PROBE_NONE)
    return LLVMBuildCall2(builder, gen->read_type, read, args, 2, "read");

  LLVMValueRef probe = LLVMGetParam(gen->eval, 3);
  LLVMValueRef raw = LLVMBuildCall2(builder, gen->probe_type, probe, args, 2, "probe");
  if (op.left == FC_PROBE_FIRST)
    return emit_first_asn(gen, raw);

  LLVMBasicBlockRef origin = LLVMGetInsertBlock(builder);
  LLVMBasicBlockRef lookup = block(gen, gen->eval, "lookup");
  LLVMBasicBlockRef merge = block(gen, gen->eval, "merge");
  LLVMValueRef mask = LLVMConstInt(gen->wide, UINT64_C(1) << op.right, 0);
  LLVMValueRef bit = LLVMBuildAnd(builder, raw, mask, "bit");
  LLVMValueRef possible = LLVMBuildICmp(builder, LLVMIntNE, bit, LLVMConstNull(gen->wide), "possible");
  LLVMBuildCondBr(builder, possible, lookup, merge);
  LLVMPositionBuilderAtEnd(builder, lookup);
  LLVMValueRef value = LLVMBuildCall2(builder, gen->read_type, read, args, 2, "read");
  LLVMBuildBr(builder, merge);
  LLVMPositionBuilderAtEnd(builder, merge);
  LLVMValueRef result = LLVMBuildPhi(builder, gen->word, "value");
  LLVMValueRef absent = word(gen, 0);
  LLVMAddIncoming(result, &absent, &origin, 1);
  LLVMAddIncoming(result, &value, &lookup, 1);
  return result;
}

static void
emit_scalar(struct emitter *gen)
{
  LLVMBuilderRef builder = gen->builder;
  LLVMValueRef eval = gen->eval;
  LLVMValueRef values[BIRD_FC_SLOTS] = {};
  LLVMValueRef locals[BIRD_FC_LOCALS] = {};
  LLVMBasicBlockRef labels[BIRD_FC_SLOTS] = {};
  for (unsigned pc = 0; pc < gen->ir->count; pc++)
    labels[pc] = block(gen, eval, "op");
  LLVMPositionBuilderAtEnd(builder, labels[0]);
  for (unsigned pc = 0; pc < gen->ir->count; pc++)
  {
    struct bird_fc_insn op = gen->ir->code[pc];
    if ((op.op == FC_LOCAL || op.op == FC_STORE) && !locals[op.imm])
      locals[op.imm] = LLVMBuildAlloca(builder, gen->word, "local");
  }
  if (getenv("BIRD_FC_PROFILE"))
  {
    LLVMPositionBuilderAtEnd(builder, labels[0]);
    gen->steps = LLVMBuildAlloca(builder, gen->word, "steps");
    LLVMBuildStore(builder, word(gen, 0), gen->steps);
  }
  for (unsigned pc = 0; pc < gen->ir->count; pc++)
  {
    struct bird_fc_insn op = gen->ir->code[pc];
    LLVMPositionBuilderAtEnd(builder, labels[pc]);
    if (gen->steps && (op.op != FC_STEP))
    {
      LLVMValueRef count = LLVMBuildLoad2(builder, gen->word, gen->steps, "executed");
      LLVMBuildStore(builder, LLVMBuildAdd(builder, count, word(gen, 1), "inc"), gen->steps);
    }
    LLVMValueRef args[] = { LLVMGetParam(eval, 0), word(gen, op.imm) };
    LLVMValueRef left = op.op == FC_READ ? NULL : values[op.left];
    switch (op.op)
    {
    case FC_IMM: values[pc] = args[1]; break;
    case FC_LOCAL: values[pc] = LLVMBuildLoad2(builder, gen->word, locals[op.imm], "var"); break;
    case FC_STORE: LLVMBuildStore(builder, left, locals[op.imm]); break;
    case FC_DIV_CONST: values[pc] = LLVMBuildUDiv(builder, left, args[1], "quotient"); break;
    case FC_PAIR_ASN: values[pc] = LLVMBuildLShr(builder, left, word(gen, 16), "asn"); break;
    case FC_REPEAT:
      LLVMBuildBr(builder, labels[op.imm]);
      continue;
    case FC_COPY: values[pc] = left; break;
    case FC_READ: values[pc] = emit_read(gen, op, args); break;
    case FC_STEP:
      emit_result(gen, LLVMBuildCall2(builder, gen->read_type, LLVMGetParam(eval, 2), args, 2, "resume"));
      continue;
    case FC_RETURN:
      emit_result(gen, args[1]);
      continue;
    case FC_BRANCH:
      LLVMBuildCondBr(builder, LLVMBuildICmp(builder, LLVMIntNE, left, word(gen, 0), "test"),
                      labels[op.imm], labels[op.right]);
      continue;
    default: values[pc] = arithmetic(gen, op.op, left, values[op.right]);
    }
    if (pc + 1 < gen->ir->count)
      LLVMBuildBr(builder, labels[pc+1]);
  }
}

static void
emit_prefetch(struct emitter *gen, LLVMValueRef fn, LLVMValueRef ctx)
{
  unsigned id = LLVMLookupIntrinsicID("llvm.prefetch", strlen("llvm.prefetch"));
  LLVMValueRef intrinsic = LLVMGetIntrinsicDeclaration(gen->module, id, &gen->ptr, 1);
  LLVMTypeRef type = LLVMIntrinsicGetType(gen->context, id, &gen->ptr, 1);
  LLVMTypeRef args[] = { gen->ptr, gen->word };
  LLVMTypeRef address_type = LLVMFunctionType(gen->ptr, args, 2, 0);

  for (uint32_t pc = 0; pc < gen->ir->count; pc++)
  {
    struct bird_fc_insn op = gen->ir->code[pc];
    if (op.op != FC_READ) continue;
    LLVMValueRef input[] = { ctx, word(gen, op.imm) };
    LLVMValueRef address = LLVMBuildCall2(gen->builder, address_type,
                                          LLVMGetParam(fn, 5), input, 2, "address");
    LLVMValueRef params[] = { address, word(gen, 0), word(gen, 2), word(gen, 1) };
    LLVMBuildCall2(gen->builder, type, intrinsic, params, 4, "");
  }
}

static void
emit_batch(struct emitter *gen)
{
  LLVMBuilderRef builder = gen->builder;
  LLVMTypeRef args[] = { gen->ptr, gen->word, gen->ptr, gen->ptr, gen->ptr, gen->ptr, gen->ptr };
  LLVMTypeRef type = LLVMFunctionType(LLVMVoidTypeInContext(gen->context), args, 7, 0);
  LLVMValueRef fn = LLVMAddFunction(gen->module, "bird_batch_v1", type);
  LLVMBasicBlockRef entry = block(gen, fn, "entry"), loop = block(gen, fn, "schedule");
  LLVMBasicBlockRef prefetch = block(gen, fn, "prefetch"), run = block(gen, fn, "resume");
  LLVMBasicBlockRef next = block(gen, fn, "next"), done = block(gen, fn, "done");
  LLVMPositionBuilderAtEnd(builder, entry);
  LLVMBuildBr(builder, loop);
  LLVMPositionBuilderAtEnd(builder, loop);
  LLVMValueRef state = LLVMBuildPhi(builder, gen->word, "state");
  LLVMValueRef index = LLVMBuildPhi(builder, gen->word, "lane");
  LLVMValueRef zero = word(gen, 0), one = word(gen, 1);
  LLVMAddIncoming(state, &zero, &entry, 1);
  LLVMAddIncoming(index, &zero, &entry, 1);
  LLVMValueRef ref = LLVMBuildGEP2(builder, gen->ptr, LLVMGetParam(fn, 0), &index, 1, "ref");
  LLVMValueRef ctx = LLVMBuildLoad2(builder, gen->ptr, ref, "ctx");
  LLVMValueRef dispatch = LLVMBuildSwitch(builder, state, done, 2);
  LLVMAddCase(dispatch, zero, prefetch);
  LLVMAddCase(dispatch, one, run);
  LLVMPositionBuilderAtEnd(builder, prefetch);
  emit_prefetch(gen, fn, ctx);
  LLVMBuildBr(builder, next);
  LLVMPositionBuilderAtEnd(builder, run);
  LLVMValueRef input[] = { ctx, LLVMGetParam(fn, 3), LLVMGetParam(fn, 4), LLVMGetParam(fn, 6) };
  LLVMValueRef result = LLVMBuildCall2(builder, gen->eval_type, gen->eval, input, 4, "result");
  LLVMValueRef slot = LLVMBuildGEP2(builder, gen->word, LLVMGetParam(fn, 2), &index, 1, "out");
  LLVMBuildStore(builder, result, slot);
  LLVMBuildBr(builder, next);
  LLVMPositionBuilderAtEnd(builder, next);
  LLVMValueRef pos = LLVMBuildAdd(builder, index, one, "pos");
  LLVMValueRef wrap = LLVMBuildICmp(builder, LLVMIntEQ, pos, LLVMGetParam(fn, 1), "wrap");
  LLVMValueRef lane = LLVMBuildSelect(builder, wrap, zero, pos, "lane.next");
  LLVMValueRef phase = LLVMBuildSelect(builder, wrap, one, state, "state.next");
  LLVMAddIncoming(state, &phase, &next, 1);
  LLVMAddIncoming(index, &lane, &next, 1);
  LLVMValueRef last = LLVMBuildICmp(builder, LLVMIntEQ, state, one, "evaluated");
  LLVMBuildCondBr(builder, LLVMBuildAnd(builder, wrap, last, "finished"), done, loop);
  LLVMPositionBuilderAtEnd(builder, done);
  LLVMBuildRetVoid(builder);
}

static void
generate(struct emitter *gen)
{
  gen->word = LLVMInt32TypeInContext(gen->context);
  gen->wide = LLVMInt64TypeInContext(gen->context);
  gen->ptr = LLVMPointerTypeInContext(gen->context, 0);
  LLVMTypeRef read_args[] = { gen->ptr, gen->word };
  gen->read_type = LLVMFunctionType(gen->word, read_args, 2, 0);
  gen->probe_type = LLVMFunctionType(gen->wide, read_args, 2, 0);
  LLVMTypeRef params[] = { gen->ptr, gen->ptr, gen->ptr, gen->ptr };
  gen->eval_type = LLVMFunctionType(gen->word, params, 4, 0);
  gen->eval = LLVMAddFunction(gen->module, "bird_eval_v1", gen->eval_type);
  char symbol[300];
  snprintf(symbol, sizeof(symbol), "bird_filter_%s", gen->ir->name);
  for (char *pos = symbol; *pos; pos++)
    if (!strchr("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789", *pos))
      *pos = '_';
  LLVMAddAlias2(gen->module, gen->eval_type, 0, gen->eval, symbol);
  emit_scalar(gen);
  emit_batch(gen);
}

static int
optimize(struct emitter *gen, LLVMTargetMachineRef machine, const char *pipeline)
{
  if (LLVMVerifyModule(gen->module, LLVMPrintMessageAction, NULL)) return -1;
  LLVMPassBuilderOptionsRef options = LLVMCreatePassBuilderOptions();
  LLVMErrorRef error = LLVMRunPasses(gen->module, pipeline, machine, options);
  LLVMDisposePassBuilderOptions(options);
  if (!error) return 0;
  char *message = LLVMGetErrorMessage(error);
  fprintf(stderr, "LLVM filter %s: %s\n", gen->ir->name, message);
  LLVMDisposeErrorMessage(message);
  return -1;
}

int
emit_object(const struct backend *backend, const struct f_opt_ir *ir, const char *path)
{
  char *triple = LLVMGetDefaultTargetTriple();
  LLVMTargetRef target;
  char *error = NULL;
  int result = -1;
  if (LLVMGetTargetFromTriple(triple, &target, &error)) goto done;
  LLVMTargetMachineRef machine = LLVMCreateTargetMachine(target, triple, "generic", "",
      LLVMCodeGenLevelDefault, LLVMRelocPIC, LLVMCodeModelDefault);
  if (!machine) goto done;

  struct emitter gen = { .context = LLVMContextCreate(), .ir = ir };
  gen.module = LLVMModuleCreateWithNameInContext(ir->name, gen.context);
  gen.builder = LLVMCreateBuilderInContext(gen.context);
  LLVMSetTarget(gen.module, triple);
  LLVMTargetDataRef layout = LLVMCreateTargetDataLayout(machine);
  LLVMSetModuleDataLayout(gen.module, layout);
  LLVMDisposeTargetData(layout);
  generate(&gen);
  if (!optimize(&gen, machine, backend->pipeline))
    result = LLVMTargetMachineEmitToFile(machine, gen.module, (char *) path, LLVMObjectFile, &error);
  LLVMDisposeBuilder(gen.builder);
  LLVMDisposeModule(gen.module);
  LLVMContextDispose(gen.context);
  LLVMDisposeTargetMachine(machine);
done:
  if (error)
  {
    fprintf(stderr, "LLVM filter %s: %s\n", ir->name, error);
    LLVMDisposeMessage(error);
  }
  LLVMDisposeMessage(triple);
  return result;
}
