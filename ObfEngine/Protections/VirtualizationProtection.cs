using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace ObfEngine.Protections
{
    /// <summary>
    /// Translates supported IL into the stack VM bytecode understood by
    /// ObfRuntime.Vm and replaces the method body with a small stub that
    /// marhshals arguments into object[] and invokes the VM.
    /// Methods that cannot be represented safely (exception handlers,
    /// byref locals/params, struct this-calls, constructors, generics,
    /// unsupported opcodes...) are skipped and counted.
    /// </summary>
    public class VirtualizationProtection : ProtectionBase
    {
        // VM opcodes (must match ObfRuntime.Vm)
        const byte OP_NOP = 0x01, OP_LDC_I4 = 0x02, OP_LDC_I8 = 0x03, OP_LDC_R4 = 0x04, OP_LDC_R8 = 0x05,
            OP_LDC_STR = 0x06, OP_LDC_NULL = 0x07, OP_LDARG = 0x08, OP_LDLOC = 0x09, OP_STARG = 0x0A,
            OP_STLOC = 0x0B, OP_DUP = 0x0C, OP_POP = 0x0D,
            OP_ADD = 0x10, OP_SUB = 0x11, OP_MUL = 0x12, OP_DIV = 0x13, OP_REM = 0x14, OP_AND = 0x15,
            OP_OR = 0x16, OP_XOR = 0x17, OP_SHL = 0x18, OP_SHR = 0x19, OP_NEG = 0x1A, OP_NOT = 0x1B, OP_CONV = 0x1C,
            OP_CEQ = 0x20, OP_CGT = 0x21, OP_CLT = 0x22, OP_CGT_UN = 0x23, OP_CLT_UN = 0x24,
            OP_BR = 0x30, OP_BRTRUE = 0x31, OP_BRFALSE = 0x32, OP_SWITCH = 0x33,
            OP_CALL = 0x40, OP_LDFLD = 0x41, OP_STFLD = 0x42, OP_LDSFLD = 0x43, OP_STSFLD = 0x44,
            OP_CASTCLASS = 0x45, OP_ISINST = 0x46, OP_BOX = 0x47, OP_UNBOX_ANY = 0x48, OP_NEWARR = 0x49,
            OP_LDLEN = 0x4A, OP_LDELEM = 0x4B, OP_STELEM = 0x4C, OP_RET = 0x50;

        const byte CALL_INSTANCE = 1, CALL_NEWOBJ = 2;

        private readonly DelegateFactory factory;
        private TypeDef holderType;
        private readonly Dictionary<int, int> tokenTable = new Dictionary<int, int>();

        // NOTE: dnlib renumbers metadata tokens on write, so VM bytecode stores
        // stable indices into a runtime table bound at startup via ldtoken
        // (see RuntimeInjector). Falls back to BindVm table in ObfRuntime.Vm.
        private int TableIndex(ICodedToken t)
        {
            if (t == null) throw new InvalidOperationException("null token operand");
            int original = t.MDToken.ToInt32();
            int idx;
            if (tokenTable.TryGetValue(original, out idx)) return idx;
            idx = ctx.VmBinds.Count;
            tokenTable[original] = idx;
            ctx.VmBinds.Add(new VmBindReq { Index = idx, Operand = t });
            return idx;
        }

        public VirtualizationProtection(Ctx ctx, ObfuscationReport report) : base(ctx, report)
        {
            factory = new DelegateFactory(ctx);
        }

        public override void Run()
        {
            var vo = ctx.Options.VirtualizeOptions;
            if (vo.Mode == VirtualizeMode.None) return;

            var candidates = new List<MethodDef>();
            foreach (var t in EnumerateTypes(ctx.Module))
            {
                foreach (var m in t.Methods)
                {
                    if (!IsEligible(m)) continue;
                    if (!MatchesMasks(m)) continue;
                    if (vo.Mode == VirtualizeMode.KeyMethods && !IsKeyCandidate(m)) continue;
                    candidates.Add(m);
                }
            }

            // Rank: score descending, then name for determinism.
            candidates.Sort((x, y) =>
            {
                int c = Score(y).CompareTo(Score(x));
                return c != 0 ? c : string.Compare(x.FullName, y.FullName, StringComparison.Ordinal);
            });

            int cap = vo.MaxMethods > 0 ? vo.MaxMethods : int.MaxValue;
            int done = 0;
            foreach (var m in candidates)
            {
                if (done >= cap) break;
                try
                {
                    if (VirtualizeOne(m)) done++;
                }
                catch (Exception ex)
                {
                    report.SkippedVirtualization++;
                    ctx.Warn("Виртуализация пропущена для " + m.FullName + ": " + ex.Message);
                }
            }
            report.SkippedVirtualization += Math.Max(0, candidates.Count - done > 0 ? 0 : 0);
            ctx.LogMsg("Виртуализация: обработано методов " + done + ", кандидатов " + candidates.Count);
        }

        private bool IsKeyCandidate(MethodDef m)
        {
            var vo = ctx.Options.VirtualizeOptions;
            int size = m.Body != null ? m.Body.Instructions.Sum(i => i.GetSize()) : 0;
            if (size >= Math.Max(1, vo.MinIlSize)) return true;
            return Score(m) >= 40;
        }

        private int Score(MethodDef m)
        {
            int s = 0;
            int size = m.Body != null ? m.Body.Instructions.Sum(i => i.GetSize()) : 0;
            s += size / 8;
            string name = (m.Name + " " + (m.DeclaringType != null ? m.DeclaringType.Name : "")).ToLowerInvariant();
            string[] hot = { "key", "license", "auth", "crypto", "check", "verify", "valid", "token", "password", "hmac", "aes", "rsa", "sign", "hash", "secret", "crypt", "decrypt", "encrypt" };
            foreach (var h in hot) if (name.Contains(h)) s += 25;
            if (m.HasBody)
            {
                foreach (var i in m.Body.Instructions)
                {
                    var im = i.Operand as IMethod;
                    if (im != null)
                    {
                        string cn = im.Name.ToLowerInvariant();
                        foreach (var h in hot) if (cn.Contains(h)) { s += 5; break; }
                    }
                }
            }
            return s;
        }

        private bool MatchesMasks(MethodDef m)
        {
            var vo = ctx.Options.VirtualizeOptions;
            string full = m.FullName;
            if (!string.IsNullOrWhiteSpace(vo.ExcludeMask) && Wildcard(vo.ExcludeMask, full)) return false;
            if (!string.IsNullOrWhiteSpace(vo.IncludeMask) && !Wildcard(vo.IncludeMask, full)) return false;
            return true;
        }

        private static bool Wildcard(string pattern, string input)
        {
            string rx = "^" + Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
            return Regex.IsMatch(input, rx, RegexOptions.IgnoreCase);
        }

        private bool IsEligible(MethodDef m)
        {
            if (m == null || !m.HasBody) return false;
            if (ctx.GeneratedMethods.Contains(m) || ctx.SkipMethods.Contains(m)) return false;
            if (IsHarmonyPatchMethod(m)) return false; // Harmony rewrites/calls these by convention
            if (m.Name == ".ctor" || m.Name == ".cctor") return false;
            if (m.Name.ToString().Contains("<")) return false;
            if (m.IsAbstract || m.IsPinvokeImpl) return false;
            if (m.ImplMap != null) return false;
            if ((m.ImplAttributes & MethodImplAttributes.InternalCall) != 0) return false;
            if ((m.ImplAttributes & MethodImplAttributes.Runtime) != 0) return false;
            if (m.GenericParameters.Count > 0) return false;
            if (m.Body.ExceptionHandlers.Count > 0) return false;
            if (m.MethodSig.IsVarArg || m.MethodSig.ExplicitThis) return false;

            var dt = m.DeclaringType;
            if (dt == null) return false;
            if (dt.IsValueType || dt.IsInterface) return false;
            if (dt.GenericParameters.Count > 0) return false;
            if (dt.Name.ToString().Contains("<")) return false;
            if (HasCompilerGenerated(dt)) return false;
            if (IsDelegate(dt)) return false;
            if (ctx.Module.ManagedEntryPoint == m) return false;

            if (!IsSupportedSigType(m.MethodSig.RetType)) return false;
            foreach (var p in m.MethodSig.Params)
                if (!IsSupportedSigType(p)) return false;
            if (m.Body.Variables.Count > 4096) return false;
            foreach (var v in m.Body.Variables)
                if (!IsSupportedSigType(v.Type)) return false;

            foreach (var instr in m.Body.Instructions)
            {
                if (!IsSupportedInstruction(m, instr)) return false;
            }
            return true;
        }

        private static bool HasCompilerGenerated(TypeDef t)
        {
            foreach (var ca in t.CustomAttributes)
                if (ca.TypeFullName.Contains("CompilerGeneratedAttribute")) return true;
            return false;
        }

        private static bool IsDelegate(TypeDef t)
        {
            return t.BaseType != null && t.BaseType.FullName == "System.MulticastDelegate";
        }

        private static bool IsSupportedSigType(TypeSig t)
        {
            if (t == null) return false;
            if (t.IsByRef || t.IsPointer) return false;
            if (t is FnPtrSig) return false;
            if (t is PtrSig) return false;
            if (t is GenericParam) return false;
            if (t is ModifierSig) return false;
            return true;
        }

        private bool IsSupportedInstruction(MethodDef m, Instruction instr)
        {
            byte dummy;
            if (!TryMap(m, instr, out dummy, out var kind)) return false;
            switch (kind)
            {
                case Kind.Call:
                case Kind.NewObj:
                    {
                        var im = instr.Operand as IMethod;
                        if (im == null) return false;
                        if (im.MethodSig == null) return false;
                        foreach (var p in im.MethodSig.Params)
                            if (p.IsByRef || p.IsPointer) return false;
                        if (kind == Kind.Call && im.MethodSig.HasThis)
                        {
                            var decl = im.DeclaringType;
                            if (decl != null && ResolveIsValueType(decl)) return false;
                        }
                        return true;
                    }
                case Kind.Str:
                    {
                        var str = instr.Operand as string;
                        if (str != null && Encoding.UTF8.GetByteCount(str) > 65000) return false;
                        return true;
                    }
                default:
                    return true;
            }
        }

        private enum Kind { None, Call, NewObj, Str }

        private bool TryMap(MethodDef m, Instruction instr, out byte vmOp, out Kind kind)
        {
            vmOp = 0; kind = Kind.None;
            switch (instr.OpCode.Code)
            {
                case Code.Nop: vmOp = OP_NOP; return true;
                case Code.Ldnull: vmOp = OP_LDC_NULL; return true;
                case Code.Ldc_I4_M1: case Code.Ldc_I4_0: case Code.Ldc_I4_1: case Code.Ldc_I4_2:
                case Code.Ldc_I4_3: case Code.Ldc_I4_4: case Code.Ldc_I4_5: case Code.Ldc_I4_6:
                case Code.Ldc_I4_7: case Code.Ldc_I4_8: case Code.Ldc_I4_S: case Code.Ldc_I4:
                    vmOp = OP_LDC_I4; return true;
                case Code.Ldc_I8: vmOp = OP_LDC_I8; return true;
                case Code.Ldc_R4: vmOp = OP_LDC_R4; return true;
                case Code.Ldc_R8: vmOp = OP_LDC_R8; return true;
                case Code.Ldstr: vmOp = OP_LDC_STR; kind = Kind.Str; return true;
                case Code.Ldarg_0: case Code.Ldarg_1: case Code.Ldarg_2: case Code.Ldarg_3:
                case Code.Ldarg_S: case Code.Ldarg:
                    vmOp = OP_LDARG; return true;
                case Code.Starg_S: case Code.Starg:
                    vmOp = OP_STARG; return true;
                case Code.Ldloc_0: case Code.Ldloc_1: case Code.Ldloc_2: case Code.Ldloc_3:
                case Code.Ldloc_S: case Code.Ldloc:
                    vmOp = OP_LDLOC; return true;
                case Code.Stloc_0: case Code.Stloc_1: case Code.Stloc_2: case Code.Stloc_3:
                case Code.Stloc_S: case Code.Stloc:
                    vmOp = OP_STLOC; return true;
                case Code.Dup: vmOp = OP_DUP; return true;
                case Code.Pop: vmOp = OP_POP; return true;
                case Code.Add: vmOp = OP_ADD; return true;
                case Code.Sub: vmOp = OP_SUB; return true;
                case Code.Mul: vmOp = OP_MUL; return true;
                case Code.Div: case Code.Div_Un: vmOp = OP_DIV; return true;
                case Code.Rem: case Code.Rem_Un: vmOp = OP_REM; return true;
                case Code.And: vmOp = OP_AND; return true;
                case Code.Or: vmOp = OP_OR; return true;
                case Code.Xor: vmOp = OP_XOR; return true;
                case Code.Shl: vmOp = OP_SHL; return true;
                case Code.Shr: case Code.Shr_Un: vmOp = OP_SHR; return true;
                case Code.Neg: vmOp = OP_NEG; return true;
                case Code.Not: vmOp = OP_NOT; return true;
                case Code.Conv_I1: case Code.Conv_Ovf_I1: case Code.Conv_Ovf_I1_Un:
                case Code.Conv_U1: case Code.Conv_Ovf_U1: case Code.Conv_Ovf_U1_Un:
                case Code.Conv_I2: case Code.Conv_Ovf_I2: case Code.Conv_Ovf_I2_Un:
                case Code.Conv_U2: case Code.Conv_Ovf_U2: case Code.Conv_Ovf_U2_Un:
                case Code.Conv_I4: case Code.Conv_Ovf_I4: case Code.Conv_Ovf_I4_Un:
                case Code.Conv_U4: case Code.Conv_Ovf_U4: case Code.Conv_Ovf_U4_Un:
                case Code.Conv_I8: case Code.Conv_Ovf_I8: case Code.Conv_Ovf_I8_Un:
                case Code.Conv_U8: case Code.Conv_Ovf_U8: case Code.Conv_Ovf_U8_Un:
                case Code.Conv_I: case Code.Conv_Ovf_I: case Code.Conv_Ovf_I_Un:
                case Code.Conv_U: case Code.Conv_Ovf_U: case Code.Conv_Ovf_U_Un:
                case Code.Conv_R4: case Code.Conv_R8: case Code.Conv_R_Un:
                    vmOp = OP_CONV; return true;
                case Code.Ceq: vmOp = OP_CEQ; return true;
                case Code.Cgt: vmOp = OP_CGT; return true;
                case Code.Clt: vmOp = OP_CLT; return true;
                case Code.Cgt_Un: vmOp = OP_CGT_UN; return true;
                case Code.Clt_Un: vmOp = OP_CLT_UN; return true;
                case Code.Br: case Code.Br_S: vmOp = OP_BR; return true;
                case Code.Brtrue: case Code.Brtrue_S: vmOp = OP_BRTRUE; return true;
                case Code.Brfalse: case Code.Brfalse_S: vmOp = OP_BRFALSE; return true;
                case Code.Beq: case Code.Beq_S: vmOp = OP_BRTRUE; return true;
                case Code.Bne_Un: case Code.Bne_Un_S: vmOp = OP_BRFALSE; return true;
                case Code.Bge: case Code.Bge_S: vmOp = OP_BRFALSE; return true;
                case Code.Bgt: case Code.Bgt_S: vmOp = OP_BRTRUE; return true;
                case Code.Ble: case Code.Ble_S: vmOp = OP_BRFALSE; return true;
                case Code.Blt: case Code.Blt_S: vmOp = OP_BRTRUE; return true;
                case Code.Bge_Un: case Code.Bge_Un_S: vmOp = OP_BRFALSE; return true;
                case Code.Bgt_Un: case Code.Bgt_Un_S: vmOp = OP_BRTRUE; return true;
                case Code.Ble_Un: case Code.Ble_Un_S: vmOp = OP_BRFALSE; return true;
                case Code.Blt_Un: case Code.Blt_Un_S: vmOp = OP_BRTRUE; return true;
                case Code.Switch: vmOp = OP_SWITCH; return true;
                case Code.Call: case Code.Callvirt: vmOp = OP_CALL; kind = Kind.Call; return true;
                case Code.Newobj: vmOp = OP_CALL; kind = Kind.NewObj; return true;
                case Code.Ldfld: vmOp = OP_LDFLD; return true;
                case Code.Stfld: vmOp = OP_STFLD; return true;
                case Code.Ldsfld: vmOp = OP_LDSFLD; return true;
                case Code.Stsfld: vmOp = OP_STSFLD; return true;
                case Code.Castclass: vmOp = OP_CASTCLASS; return true;
                case Code.Isinst: vmOp = OP_ISINST; return true;
                case Code.Box: vmOp = OP_BOX; return true;
                case Code.Unbox_Any: vmOp = OP_UNBOX_ANY; return true;
                case Code.Newarr: vmOp = OP_NEWARR; return true;
                case Code.Ldlen: vmOp = OP_LDLEN; return true;
                case Code.Ldelem: case Code.Ldelem_I1: case Code.Ldelem_U1: case Code.Ldelem_I2:
                case Code.Ldelem_U2: case Code.Ldelem_I4: case Code.Ldelem_U4: case Code.Ldelem_I8:
                case Code.Ldelem_I: case Code.Ldelem_R4: case Code.Ldelem_R8: case Code.Ldelem_Ref:
                    vmOp = OP_LDELEM; return true;
                case Code.Stelem: case Code.Stelem_I1: case Code.Stelem_I2:
                case Code.Stelem_I4: case Code.Stelem_I8:
                case Code.Stelem_I: case Code.Stelem_R4: case Code.Stelem_R8: case Code.Stelem_Ref:
                    vmOp = OP_STELEM; return true;
                case Code.Ret: vmOp = OP_RET; return true;
                default: return false;
            }
        }

        private bool VirtualizeOne(MethodDef m)
        {
            byte[] plain = Encode(m);
            byte[] encrypted = Encrypt(plain);
            EnsureRunner();
            EnsureHolder();

            var cor = ctx.Module.CorLibTypes;
            var codeField = new FieldDefUser(ctx.UniqueName("C"),
                new FieldSig(new SZArraySig(cor.Byte)),
                FieldAttributes.Public | FieldAttributes.Static);
            holderType.Fields.Add(codeField);
            ctx.GeneratedFields.Add(codeField);

            ctx.Codes.Add(new CodeReq { Field = codeField, Base64 = Convert.ToBase64String(encrypted) });

            BuildStub(m, codeField);
            ctx.VirtualizedMethods.Add(m);
            report.VirtualizedMethods++;
            return true;
        }

        private void EnsureRunner()
        {
            if (ctx.VmRunnerType != null) return;
            var cor = ctx.Module.CorLibTypes;
            var paramTypes = new List<TypeSig>
            {
                new SZArraySig(cor.Byte),
                new SZArraySig(cor.Object),
                new SZArraySig(cor.Object),
            };
            FieldDef field;
            var delType = factory.Create(paramTypes, cor.Object, out field);
            ctx.VmRunnerType = delType;
            ctx.VmRunnerField = field;
        }

        private void EnsureHolder()
        {
            if (holderType != null) return;
            holderType = new TypeDefUser(ctx.GeneratedNamespace, ctx.UniqueName("VMH"), ctx.CorType("System", "Object"));
            holderType.Attributes = TypeAttributes.Class | TypeAttributes.NotPublic | TypeAttributes.Abstract |
                                    TypeAttributes.Sealed | TypeAttributes.AutoLayout | TypeAttributes.AnsiClass |
                                    TypeAttributes.BeforeFieldInit;
            ctx.Module.Types.Add(holderType);
            ctx.GeneratedTypes.Add(holderType);
        }

        private void BuildStub(MethodDef m, FieldDef codeField)
        {
            var sig = m.MethodSig;
            var cor = ctx.Module.CorLibTypes;
            TypeSig objArray = new SZArraySig(cor.Object);
            bool hasThis = sig.HasThis;
            int argCount = sig.Params.Count + (hasThis ? 1 : 0);
            int localCount = m.Body.Variables.Count;

            var newBody = new CilBody();
            var b = new IlBuilder(m) { };
            // IlBuilder created its own body; we instead build manually below.
            m.Body = newBody;
            var ins = newBody.Instructions;
            Action<Instruction> emit = i => ins.Add(i);

            var argsLoc = newBody.AddLocal(objArray);
            var localsLoc = newBody.AddLocal(objArray);

            if (ctx.Options.AntiDebugTick && ctx.TickType != null && ctx.TickField != null)
            {
                var tickInvoke = ctx.TickType.Methods.First(x => x.Name == "Invoke");
                emit(Il.I(OpCodes.Ldsfld, ctx.TickField));
                emit(Il.I(OpCodes.Callvirt, tickInvoke));
            }

            emit(Il.I(OpCodes.Ldc_I4, argCount));
            emit(Il.I(OpCodes.Newarr, ctx.CorType("System", "Object")));
            emit(Il.I(OpCodes.Stloc, argsLoc));

            for (int i = 0; i < argCount; i++)
            {
                TypeSig argType;
                if (i == 0 && hasThis)
                    argType = m.DeclaringType.ToTypeSig();
                else
                    argType = sig.Params[hasThis ? i - 1 : i];

                emit(Il.I(OpCodes.Ldloc, argsLoc));
                emit(Il.I(OpCodes.Ldc_I4, i));
                emit(Il.I(OpCodes.Ldarg, m.Parameters[i]));
                if (NeedsBox(argType))
                    emit(Il.I(OpCodes.Box, argType));
                emit(Il.I(OpCodes.Stelem_Ref));
            }

            emit(Il.I(OpCodes.Ldc_I4, localCount));
            emit(Il.I(OpCodes.Newarr, ctx.CorType("System", "Object")));
            emit(Il.I(OpCodes.Stloc, localsLoc));

            var runnerInvoke = ctx.VmRunnerType.Methods.First(x => x.Name == "Invoke");
            emit(Il.I(OpCodes.Ldsfld, ctx.VmRunnerField));
            emit(Il.I(OpCodes.Ldsfld, codeField));
            emit(Il.I(OpCodes.Ldloc, argsLoc));
            emit(Il.I(OpCodes.Ldloc, localsLoc));
            emit(Il.I(OpCodes.Callvirt, runnerInvoke));

            if (sig.RetType.ElementType == ElementType.Void)
            {
                emit(Il.I(OpCodes.Pop));
            }
            else if (IsValueTypeSig(sig.RetType))
            {
                emit(Il.I(OpCodes.Unbox_Any, sig.RetType));
            }
            else
            {
                emit(Il.I(OpCodes.Castclass, sig.RetType));
            }
            emit(Il.I(OpCodes.Ret));
            newBody.MaxStack = 32;
            newBody.KeepOldMaxStack = true;
        }

        private bool NeedsBox(TypeSig t)
        {
            return IsValueTypeSig(t);
        }

        private bool IsValueTypeSig(TypeSig t)
        {
            if (t == null) return false;
            // GenericInstSig.ElementType is GenericInst, not ValueType/Class,
            // so unwrap it first (e.g. Box<int>, Nullable<float>).
            var gi0 = t as GenericInstSig;
            if (gi0 != null && gi0.GenericType != null) return IsValueTypeSig(gi0.GenericType);
            var et = t.ElementType;
            switch (et)
            {
                case ElementType.I1: case ElementType.U1: case ElementType.I2: case ElementType.U2:
                case ElementType.I4: case ElementType.U4: case ElementType.I8: case ElementType.U8:
                case ElementType.R4: case ElementType.R8: case ElementType.I: case ElementType.U:
                case ElementType.Boolean: case ElementType.Char:
                    return true;
                case ElementType.ValueType:
                    // A ValueTypeSig is authoritative even when the type itself
                    // cannot be resolved (e.g. UnityEngine structs whose
                    // assembly is not loadable by the engine process).
                    if (t is ValueTypeSig) return true;
                    var gi = t as GenericInstSig;
                    if (gi != null && gi.GenericType != null)
                        return gi.GenericType is ValueTypeSig || ResolveIsValueType(gi.GenericType.TypeDefOrRef);
                    var tdors = t as TypeDefOrRefSig;
                    return tdors != null && ResolveIsValueType(tdors.TypeDefOrRef);
                case ElementType.TypedByRef:
                    return false;
                default:
                    if (t is CorLibTypeSig) return false;
                    return false;
            }
        }

        private bool ResolveIsValueType(ITypeDefOrRef t)
        {
            var td = t as TypeDef;
            if (td != null) return td.IsValueType;
            var tr = t as TypeRef;
            if (tr != null)
            {
                try
                {
                    var r = tr.ResolveTypeDef();
                    return r != null && r.IsValueType;
                }
                catch { return false; }
            }
            return false;
        }

        // ---------------- Encoding ----------------

        private byte[] Encode(MethodDef m)
        {
            var ins = m.Body.Instructions;
            var offsets = new Dictionary<Instruction, int>();
            int off = 0;
            foreach (var i in ins)
            {
                offsets[i] = off;
                off += EncodeOne(m, i, null, 0).Length;
            }

            using (var ms = new MemoryStream())
            {
                foreach (var i in ins)
                {
                    int myOff = offsets[i];
                    byte[] bytes = EncodeOne(m, i, offsets, myOff);
                    ms.Write(bytes, 0, bytes.Length);
                }
                // trailing RET safety (void fall-through)
                if (ins.Count == 0 || ins[ins.Count - 1].OpCode.Code != Code.Ret)
                    ms.WriteByte(OP_RET);
                return ms.ToArray();
            }
        }

        // Conditional IL branches expand to <compare> ; <brtrue/brfalse> in the VM.
        private static byte BranchPrefix(Code code)
        {
            switch (code)
            {
                case Code.Beq: case Code.Beq_S: return OP_CEQ;
                case Code.Bne_Un: case Code.Bne_Un_S: return OP_CEQ;
                case Code.Bge: case Code.Bge_S: return OP_CLT;
                case Code.Bgt: case Code.Bgt_S: return OP_CGT;
                case Code.Ble: case Code.Ble_S: return OP_CGT;
                case Code.Blt: case Code.Blt_S: return OP_CLT;
                case Code.Bge_Un: case Code.Bge_Un_S: return OP_CLT_UN;
                case Code.Bgt_Un: case Code.Bgt_Un_S: return OP_CGT_UN;
                case Code.Ble_Un: case Code.Ble_Un_S: return OP_CGT_UN;
                case Code.Blt_Un: case Code.Blt_Un_S: return OP_CLT_UN;
                default: return 0;
            }
        }

        private byte[] EncodeOne(MethodDef m, Instruction instr, Dictionary<Instruction, int> offsets, int myOffset)
        {
            byte vmOp; Kind kind;
            if (!TryMap(m, instr, out vmOp, out kind))
                throw new InvalidOperationException("unsupported opcode " + instr.OpCode);
            byte prefix = BranchPrefix(instr.OpCode.Code);

            using (var ms = new MemoryStream())
            {
                if (prefix != 0) ms.WriteByte(prefix);
                ms.WriteByte(vmOp);
                switch (instr.OpCode.Code)
                {
                    case Code.Ldc_I4_M1: WriteI32(ms, -1); break;
                    case Code.Ldc_I4_0: WriteI32(ms, 0); break;
                    case Code.Ldc_I4_1: WriteI32(ms, 1); break;
                    case Code.Ldc_I4_2: WriteI32(ms, 2); break;
                    case Code.Ldc_I4_3: WriteI32(ms, 3); break;
                    case Code.Ldc_I4_4: WriteI32(ms, 4); break;
                    case Code.Ldc_I4_5: WriteI32(ms, 5); break;
                    case Code.Ldc_I4_6: WriteI32(ms, 6); break;
                    case Code.Ldc_I4_7: WriteI32(ms, 7); break;
                    case Code.Ldc_I4_8: WriteI32(ms, 8); break;
                    case Code.Ldc_I4_S: WriteI32(ms, (sbyte)instr.Operand); break;
                    case Code.Ldc_I4: WriteI32(ms, (int)instr.Operand); break;
                    case Code.Ldc_I8: WriteI64(ms, (long)instr.Operand); break;
                    case Code.Ldc_R4: WriteI32(ms, BitConverter.ToInt32(BitConverter.GetBytes((float)instr.Operand), 0)); break;
                    case Code.Ldc_R8: WriteI64(ms, BitConverter.ToInt64(BitConverter.GetBytes((double)instr.Operand), 0)); break;
                    case Code.Ldstr:
                        {
                            byte[] b = Encoding.UTF8.GetBytes((string)instr.Operand ?? "");
                            WriteU16(ms, (ushort)b.Length);
                            ms.Write(b, 0, b.Length);
                            break;
                        }
                    case Code.Ldarg_0: WriteU16(ms, 0); break;
                    case Code.Ldarg_1: WriteU16(ms, 1); break;
                    case Code.Ldarg_2: WriteU16(ms, 2); break;
                    case Code.Ldarg_3: WriteU16(ms, 3); break;
                    case Code.Ldarg_S: case Code.Ldarg:
                        WriteU16(ms, (ushort)ArgIndex(m, instr.Operand as Parameter)); break;
                    case Code.Starg_S: case Code.Starg:
                        WriteU16(ms, (ushort)ArgIndex(m, instr.Operand as Parameter)); break;
                    case Code.Ldloc_0: WriteU16(ms, 0); break;
                    case Code.Ldloc_1: WriteU16(ms, 1); break;
                    case Code.Ldloc_2: WriteU16(ms, 2); break;
                    case Code.Ldloc_3: WriteU16(ms, 3); break;
                    case Code.Ldloc_S: case Code.Ldloc:
                        WriteU16(ms, (ushort)LocIndex(m, instr.Operand as Local)); break;
                    case Code.Stloc_0: WriteU16(ms, 0); break;
                    case Code.Stloc_1: WriteU16(ms, 1); break;
                    case Code.Stloc_2: WriteU16(ms, 2); break;
                    case Code.Stloc_3: WriteU16(ms, 3); break;
                    case Code.Stloc_S: case Code.Stloc:
                        WriteU16(ms, (ushort)LocIndex(m, instr.Operand as Local)); break;
                    case Code.Conv_I1: case Code.Conv_Ovf_I1: case Code.Conv_Ovf_I1_Un: WriteU16(ms, 0); break;
                    case Code.Conv_U1: case Code.Conv_Ovf_U1: case Code.Conv_Ovf_U1_Un: WriteU16(ms, 1); break;
                    case Code.Conv_I2: case Code.Conv_Ovf_I2: case Code.Conv_Ovf_I2_Un: WriteU16(ms, 2); break;
                    case Code.Conv_U2: case Code.Conv_Ovf_U2: case Code.Conv_Ovf_U2_Un: WriteU16(ms, 3); break;
                    case Code.Conv_I4: case Code.Conv_Ovf_I4: case Code.Conv_Ovf_I4_Un: WriteU16(ms, 4); break;
                    case Code.Conv_U4: case Code.Conv_Ovf_U4: case Code.Conv_Ovf_U4_Un: WriteU16(ms, 5); break;
                    case Code.Conv_I8: case Code.Conv_Ovf_I8: case Code.Conv_Ovf_I8_Un: WriteU16(ms, 6); break;
                    case Code.Conv_U8: case Code.Conv_Ovf_U8: case Code.Conv_Ovf_U8_Un: WriteU16(ms, 7); break;
                    case Code.Conv_R4: WriteU16(ms, 8); break;
                    case Code.Conv_R8: case Code.Conv_R_Un: WriteU16(ms, 9); break;
                    case Code.Conv_I: case Code.Conv_Ovf_I: case Code.Conv_Ovf_I_Un: WriteU16(ms, 6); break;
                    case Code.Conv_U: case Code.Conv_Ovf_U: case Code.Conv_Ovf_U_Un: WriteU16(ms, 7); break;
                    case Code.Br: case Code.Br_S: case Code.Brtrue: case Code.Brtrue_S:
                    case Code.Brfalse: case Code.Brfalse_S:
                    case Code.Beq: case Code.Beq_S: case Code.Bne_Un: case Code.Bne_Un_S:
                    case Code.Bge: case Code.Bge_S: case Code.Bgt: case Code.Bgt_S:
                    case Code.Ble: case Code.Ble_S: case Code.Blt: case Code.Blt_S:
                    case Code.Bge_Un: case Code.Bge_Un_S: case Code.Bgt_Un: case Code.Bgt_Un_S:
                    case Code.Ble_Un: case Code.Ble_Un_S: case Code.Blt_Un: case Code.Blt_Un_S:
                        {
                            int rel = 0;
                            if (offsets != null)
                            {
                                var target = instr.Operand as Instruction;
                                int tOff;
                                if (target == null || !offsets.TryGetValue(target, out tOff))
                                    throw new InvalidOperationException("branch target outside body");
                                rel = tOff - (myOffset + (int)ms.Position + 4);
                            }
                            WriteI32(ms, rel);
                            break;
                        }
                    case Code.Switch:
                        {
                            var targets = instr.Operand as IList<Instruction>;
                            int n = targets != null ? targets.Count : 0;
                            WriteU16(ms, (ushort)n);
                            int end = myOffset + 1 + 2 + 4 * n;
                            for (int i = 0; i < n; i++)
                            {
                                int rel = 0;
                                if (offsets != null)
                                {
                                    int tOff;
                                    if (!offsets.TryGetValue(targets[i], out tOff))
                                        throw new InvalidOperationException("switch target outside body");
                                    rel = tOff - end;
                                }
                                WriteI32(ms, rel);
                            }
                            break;
                        }
                    case Code.Call: case Code.Callvirt: case Code.Newobj:
                        {
                            var im = instr.Operand as IMethod;
                            if (im == null) throw new InvalidOperationException("bad call operand");
                            WriteI32(ms, TableIndex(im));
                            int argc;
                            byte flags = 0;
                            if (instr.OpCode.Code == Code.Newobj)
                            {
                                argc = im.MethodSig.Params.Count;
                                flags = CALL_NEWOBJ;
                            }
                            else if (im.MethodSig.HasThis)
                            {
                                argc = im.MethodSig.Params.Count + 1;
                                flags = CALL_INSTANCE;
                            }
                            else
                            {
                                argc = im.MethodSig.Params.Count;
                            }
                            WriteU16(ms, (ushort)argc);
                            ms.WriteByte(flags);
                            break;
                        }
                    case Code.Ldfld: case Code.Stfld: case Code.Ldsfld: case Code.Stsfld:
                        WriteI32(ms, TableIndex(instr.Operand as IField));
                        break;
                    case Code.Castclass: case Code.Isinst: case Code.Box: case Code.Unbox_Any: case Code.Newarr:
                        WriteI32(ms, TokenOfType(instr.Operand));
                        break;
                }
                return ms.ToArray();
            }
        }

        private static int ArgIndex(MethodDef m, Parameter p)
        {
            if (p == null) throw new InvalidOperationException("missing parameter operand");
            for (int i = 0; i < m.Parameters.Count; i++)
            {
                if (ReferenceEquals(m.Parameters[i], p) || m.Parameters[i].Equals(p))
                    return i;
            }
            // fall back to declared Index (dnlib: 0-based over Parameters incl. this)
            return p.Index;
        }

        private static int LocIndex(MethodDef m, Local l)
        {
            if (l == null) throw new InvalidOperationException("missing local operand");
            for (int i = 0; i < m.Body.Variables.Count; i++)
                if (ReferenceEquals(m.Body.Variables[i], l)) return i;
            throw new InvalidOperationException("local not in body");
        }

        private int TokenOfType(object operand)
        {
            var ct = operand as ICodedToken;
            if (ct != null) return TableIndex(ct);
            var sig = operand as TypeDefOrRefSig;
            if (sig != null && sig.TypeDefOrRef is ICodedToken t2) return TableIndex(t2);
            throw new InvalidOperationException("unsupported type operand " + (operand != null ? operand.GetType().Name : "null"));
        }

        private byte[] Encrypt(byte[] plain)
        {
            byte[] key = new byte[8];
            ctx.Rnd.NextBytes(key);
            byte[] raw = new byte[11 + plain.Length];
            byte[] hdr = new byte[3];
            ctx.Rnd.NextBytes(hdr);
            Array.Copy(hdr, 0, raw, 0, 3);
            Array.Copy(key, 0, raw, 3, 8);
            for (int i = 0; i < plain.Length; i++)
                raw[11 + i] = (byte)(plain[i] ^ key[i & 7] ^ (byte)(i * 13));
            return raw;
        }

        private static void WriteI32(Stream s, int v)
        {
            byte[] b = BitConverter.GetBytes(v);
            s.Write(b, 0, 4);
        }

        private static void WriteI64(Stream s, long v)
        {
            byte[] b = BitConverter.GetBytes(v);
            s.Write(b, 0, 8);
        }

        private static void WriteU16(Stream s, ushort v)
        {
            byte[] b = BitConverter.GetBytes(v);
            s.Write(b, 0, 2);
        }
    }
}
