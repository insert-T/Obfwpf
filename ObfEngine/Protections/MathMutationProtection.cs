using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;

namespace ObfEngine.Protections
{
    /// <summary>
    /// Rewrites arithmetic operations into equivalent but harder forms.
    /// Complexity levels 1..5 (Options.MathMutationLevel):
    ///   L1: base neg-rewrites only
    ///         add -> neg; sub              a-(-b) == a+b
    ///         sub -> neg; add              a+(-b) == a-b
    ///         mul -> neg; mul; neg         -(a*(-b)) == a*b
    ///         rem -> neg; rem              a rem (-b) == a rem b (IL remainder
    ///                                      takes the dividend's sign; a trailing
    ///                                      neg would FLIP the result sign!)
    ///         div -> neg; div; neg         only for float operands (int div is
    ///                                      never rewritten: negating the divisor
    ///                                      turns int.MinValue/1 into the
    ///                                      overflowing int.MinValue/-1)
    ///   L2: L1 + one constant identity on the result (int: x^0, float: x*1.0)
    ///   L3: double-negated second operand + L1 + two identities
    ///   L4: L3 + double-negated result
    ///   L5: double-negated operand twice + L1 + three identities +
    ///       double-negated result twice
    /// Result operand kinds (int32/int64/float32/float64) are found by a
    /// conservative stack-type dataflow; when the kind is not proven, only
    /// type-safe neg wrappers are used, never typed constants.
    /// </summary>
    public class MathMutationProtection : ProtectionBase
    {
        private int level = 1;

        public MathMutationProtection(Ctx ctx, ObfuscationReport report) : base(ctx, report) { }

        public override void Run()
        {
            level = Math.Max(1, Math.Min(5, ctx.Options.MathMutationLevel));
            foreach (var m in EnumerateMethods())
            {
                if (!Eligible(m)) continue;
                Mutate(m);
            }
        }

        private enum NumKind { Unknown, I4, I8, R4, R8, Other }

        private void Mutate(MethodDef m)
        {
            var ins = m.Body.Instructions;
            NumKind[] resultKinds = level >= 2 ? SimulateResultKinds(m) : null;
            var snapshot = ins.ToArray();
            for (int idx = 0; idx < snapshot.Length; idx++)
            {
                var instr = snapshot[idx];
                Code c = instr.OpCode.Code;
                if (c != Code.Add && c != Code.Sub && c != Code.Mul &&
                    c != Code.Rem && c != Code.Div)
                    continue; // *_Ovf/_Un variants keep their exact semantics

                NumKind kind = resultKinds != null && idx < resultKinds.Length ? resultKinds[idx] : NumKind.Unknown;
                var seq = BuildReplacement(c, kind);
                if (seq == null || seq.Count == 0) continue;
                m.Body.ReplaceKeepTarget(instr, seq.ToArray());
                report.MutatedOperations++;
            }
        }

        private static Instruction Neg() { return Il.I(OpCodes.Neg); }

        private List<Instruction> BuildReplacement(Code c, NumKind kind)
        {
            bool isFloat = kind == NumKind.R4 || kind == NumKind.R8;
            var seq = new List<Instruction>();

            // L3+: second operand double-negated (identity on the top operand).
            if (level >= 3) { seq.Add(Neg()); seq.Add(Neg()); }
            if (level >= 5) { seq.Add(Neg()); seq.Add(Neg()); }

            // Base rewrite (L1).
            switch (c)
            {
                case Code.Add:
                    seq.Add(Neg()); seq.Add(Il.I(OpCodes.Sub)); break;
                case Code.Sub:
                    seq.Add(Neg()); seq.Add(Il.I(OpCodes.Add)); break;
                case Code.Mul:
                    seq.Add(Neg()); seq.Add(Il.I(OpCodes.Mul)); seq.Add(Neg()); break;
                case Code.Rem:
                    seq.Add(Neg()); seq.Add(Il.I(OpCodes.Rem)); break;
                case Code.Div:
                    if (!isFloat && level < 2) return null; // int div untouched at L1
                    if (isFloat)
                    {
                        seq.Add(Neg()); seq.Add(Il.I(OpCodes.Div)); seq.Add(Neg());
                    }
                    else
                    {
                        seq.Add(Il.I(OpCodes.Div));
                    }
                    break;
                default:
                    return null;
            }

            // Result identity wrappers.
            if (level >= 2) seq.AddRange(IdentityWrapper(kind, 1));
            if (level >= 3) seq.AddRange(IdentityWrapper(kind, 2));
            if (level >= 4) { seq.Add(Neg()); seq.Add(Neg()); }
            if (level >= 5)
            {
                seq.AddRange(IdentityWrapper(kind, 3));
                seq.Add(Neg()); seq.Add(Neg());
            }
            return seq;
        }

        // One identity layer on the single result value on the stack.
        // Exact for every value of the proven kind (including -0.0f, infinities
        // and NaN: multiplication by 1.0 and division by 1.0 are exact;
        // subtraction of 0.0 is exact; integer xor/add/mul identities are exact).
        private static List<Instruction> IdentityWrapper(NumKind kind, int which)
        {
            var seq = new List<Instruction>();
            switch (kind)
            {
                case NumKind.I4:
                    if (which == 1) { seq.Add(Il.I(OpCodes.Ldc_I4, (object)0)); seq.Add(Il.I(OpCodes.Xor)); }
                    else if (which == 2) { seq.Add(Il.I(OpCodes.Ldc_I4, (object)0)); seq.Add(Il.I(OpCodes.Add)); }
                    else { seq.Add(Il.I(OpCodes.Ldc_I4, (object)1)); seq.Add(Il.I(OpCodes.Mul)); }
                    break;
                case NumKind.I8:
                    if (which == 1) { seq.Add(Il.I(OpCodes.Ldc_I4, (object)0)); seq.Add(Il.I(OpCodes.Conv_I8)); seq.Add(Il.I(OpCodes.Xor)); }
                    else if (which == 2) { seq.Add(Il.I(OpCodes.Ldc_I4, (object)0)); seq.Add(Il.I(OpCodes.Conv_I8)); seq.Add(Il.I(OpCodes.Add)); }
                    else { seq.Add(Il.I(OpCodes.Ldc_I4, (object)1)); seq.Add(Il.I(OpCodes.Conv_I8)); seq.Add(Il.I(OpCodes.Mul)); }
                    break;
                case NumKind.R4:
                    if (which == 1) { seq.Add(Il.I(OpCodes.Ldc_R4, 1f)); seq.Add(Il.I(OpCodes.Mul)); }
                    else if (which == 2) { seq.Add(Il.I(OpCodes.Ldc_R4, 0f)); seq.Add(Il.I(OpCodes.Sub)); }
                    else { seq.Add(Il.I(OpCodes.Ldc_R4, 1f)); seq.Add(Il.I(OpCodes.Div)); }
                    break;
                case NumKind.R8:
                    if (which == 1) { seq.Add(Il.I(OpCodes.Ldc_R8, 1.0)); seq.Add(Il.I(OpCodes.Mul)); }
                    else if (which == 2) { seq.Add(Il.I(OpCodes.Ldc_R8, 0.0)); seq.Add(Il.I(OpCodes.Sub)); }
                    else { seq.Add(Il.I(OpCodes.Ldc_R8, 1.0)); seq.Add(Il.I(OpCodes.Div)); }
                    break;
                default:
                    seq.Add(Neg()); seq.Add(Neg());
                    break;
            }
            return seq;
        }

        // ---------------- conservative stack-kind dataflow ----------------

        private static NumKind Classify(TypeSig t)
        {
            if (t == null) return NumKind.Unknown;
            switch (t.ElementType)
            {
                case ElementType.I1:
                case ElementType.I2:
                case ElementType.I4:
                case ElementType.U1:
                case ElementType.U2:
                case ElementType.U4:
                case ElementType.Boolean:
                case ElementType.Char:
                    return NumKind.I4;
                case ElementType.I8:
                case ElementType.U8:
                case ElementType.I:
                case ElementType.U:
                    return NumKind.I8;
                case ElementType.R4:
                    return NumKind.R4;
                case ElementType.R8:
                    return NumKind.R8;
                default:
                    return NumKind.Other;
            }
        }

        private static bool IsInt(NumKind k) { return k == NumKind.I4 || k == NumKind.I8; }
        private static bool IsFloat(NumKind k) { return k == NumKind.R4 || k == NumKind.R8; }

        private static NumKind Combine(NumKind a, NumKind b)
        {
            if (a == b) return a;
            if (IsInt(a) && IsInt(b)) return NumKind.I8;
            if (IsFloat(a) && IsFloat(b)) return NumKind.R8;
            return NumKind.Unknown;
        }

        private static NumKind Merge(NumKind a, NumKind b)
        {
            return a == b ? a : NumKind.Unknown;
        }

        private static NumKind[] SimulateResultKinds(MethodDef m)
        {
            var ins = m.Body.Instructions;
            int n = ins.Count;
            var result = new NumKind[n];
            var states = new List<NumKind>[n];
            var poisoned = new bool[n];
            var indexOf = new Dictionary<Instruction, int>();
            for (int i = 0; i < n; i++) indexOf[ins[i]] = i;
            if (n == 0) return result;

            var queue = new Queue<int>();
            var inQueue = new bool[n];
            Action<int> enqueue = i =>
            {
                if (i >= 0 && i < n && !inQueue[i]) { queue.Enqueue(i); inQueue[i] = true; }
            };
            states[0] = new List<NumKind>();
            enqueue(0);
            int guard = 0;
            while (queue.Count > 0 && guard++ < n * 60 + 1000)
            {
                int i = queue.Dequeue();
                inQueue[i] = false;
                var st = states[i];
                if (st == null) continue;
                var outSt = Transfer(ins[i], st, poisoned[i]);
                result[i] = outSt.Count > 0 ? outSt[outSt.Count - 1] : NumKind.Unknown;
                foreach (int succ in Successors(ins, i, indexOf))
                {
                    if (states[succ] == null)
                    {
                        states[succ] = new List<NumKind>(outSt);
                        enqueue(succ);
                    }
                    else
                    {
                        var cur = states[succ];
                        if (cur.Count != outSt.Count)
                        {
                            if (!poisoned[succ]) { poisoned[succ] = true; enqueue(succ); }
                            continue;
                        }
                        bool changed = false;
                        for (int k = 0; k < cur.Count; k++)
                        {
                            var merged = Merge(cur[k], outSt[k]);
                            if (merged != cur[k]) { cur[k] = merged; changed = true; }
                        }
                        if (changed && !poisoned[succ]) enqueue(succ);
                    }
                }
            }
            return result;
        }

        private static IEnumerable<int> Successors(IList<Instruction> ins, int i, Dictionary<Instruction, int> indexOf)
        {
            var instr = ins[i];
            Code c = instr.OpCode.Code;
            if (c == Code.Ret || c == Code.Throw || c == Code.Jmp) yield break;
            if (c == Code.Br || c == Code.Leave)
            {
                var t = instr.Operand as Instruction;
                int ti;
                if (t != null && indexOf.TryGetValue(t, out ti)) yield return ti;
                yield break;
            }
            if (c == Code.Switch)
            {
                var arr = instr.Operand as IList<Instruction>;
                if (arr != null)
                {
                    foreach (var t in arr)
                    {
                        int ti;
                        if (t != null && indexOf.TryGetValue(t, out ti)) yield return ti;
                    }
                }
                yield break;
            }
            if (i + 1 < ins.Count) yield return i + 1;
            var bt = instr.Operand as Instruction;
            if (bt != null)
            {
                int ti;
                if (indexOf.TryGetValue(bt, out ti)) yield return ti;
            }
        }

        private static List<NumKind> Transfer(Instruction instr, List<NumKind> input, bool poisoned)
        {
            var st = new List<NumKind>(input);
            NumKind Pop()
            {
                if (st.Count == 0) return NumKind.Unknown;
                var v = st[st.Count - 1];
                st.RemoveAt(st.Count - 1);
                return poisoned ? NumKind.Unknown : v;
            }
            void Push(NumKind k) { st.Add(poisoned ? NumKind.Unknown : k); }
            void Pops(int count) { for (int q = 0; q < count; q++) Pop(); }

            Code c = instr.OpCode.Code;
            switch (c)
            {
                case Code.Ldc_I4_S:
                case Code.Ldc_I4:
                case Code.Ldc_I4_0:
                case Code.Ldc_I4_1:
                case Code.Ldc_I4_2:
                case Code.Ldc_I4_3:
                case Code.Ldc_I4_4:
                case Code.Ldc_I4_5:
                case Code.Ldc_I4_6:
                case Code.Ldc_I4_7:
                case Code.Ldc_I4_8:
                case Code.Ldc_I4_M1:
                    Push(NumKind.I4); break;
                case Code.Ldc_I8: Push(NumKind.I8); break;
                case Code.Ldc_R4: Push(NumKind.R4); break;
                case Code.Ldc_R8: Push(NumKind.R8); break;
                case Code.Ldstr:
                case Code.Ldnull:
                case Code.Ldftn:
                case Code.Ldvirtftn:
                case Code.Localloc:
                    if (c == Code.Localloc) Pop();
                    Push(NumKind.Other); break;
                case Code.Ldtoken: Push(NumKind.I4); break;
                case Code.Sizeof: Push(NumKind.I4); break;
                case Code.Ldloc:
                case Code.Ldloc_S:
                case Code.Ldloc_0:
                case Code.Ldloc_1:
                case Code.Ldloc_2:
                case Code.Ldloc_3:
                    {
                        var loc = instr.Operand as Local;
                        Push(loc != null ? Classify(loc.Type) : NumKind.Unknown);
                        break;
                    }
                case Code.Ldarg:
                case Code.Ldarg_S:
                case Code.Ldarg_0:
                case Code.Ldarg_1:
                case Code.Ldarg_2:
                case Code.Ldarg_3:
                    {
                        var par = instr.Operand as Parameter;
                        Push(par != null ? Classify(par.Type) : NumKind.Unknown);
                        break;
                    }
                case Code.Ldloca:
                case Code.Ldloca_S:
                case Code.Ldarga:
                case Code.Ldarga_S:
                case Code.Ldflda:
                case Code.Ldsflda:
                    Push(NumKind.Other); break;
                case Code.Ldfld:
                case Code.Ldsfld:
                    {
                        if (c == Code.Ldfld) Pop();
                        var f = instr.Operand as IField;
                        Push(f != null && f.FieldSig != null ? Classify(f.FieldSig.Type) : NumKind.Unknown);
                        break;
                    }
                case Code.Stfld:
                case Code.Stsfld:
                    Pops(c == Code.Stfld ? 2 : 1); break;
                case Code.Ldelem:
                case Code.Ldelem_I1:
                case Code.Ldelem_U1:
                case Code.Ldelem_I2:
                case Code.Ldelem_U2:
                case Code.Ldelem_I4:
                case Code.Ldelem_U4:
                case Code.Ldelem_I8:
                case Code.Ldelem_I:
                case Code.Ldelem_R4:
                case Code.Ldelem_R8:
                case Code.Ldelem_Ref:
                    Pops(2);
                    Push(Classify(instr.Operand as TypeSig));
                    break;
                case Code.Ldelema:
                    Pops(2); Push(NumKind.Other); break;
                case Code.Stelem:
                case Code.Stelem_I:
                case Code.Stelem_I1:
                case Code.Stelem_I2:
                case Code.Stelem_I4:
                case Code.Stelem_I8:
                case Code.Stelem_R4:
                case Code.Stelem_R8:
                case Code.Stelem_Ref:
                    Pops(3); break;
                case Code.Ldlen:
                    Pop(); Push(NumKind.I8); break;
                case Code.Call:
                case Code.Callvirt:
                    {
                        var im = instr.Operand as IMethod;
                        var sig = im != null ? im.MethodSig : null;
                        if (sig != null)
                        {
                            Pops(sig.Params.Count + (sig.HasThis ? 1 : 0));
                            if (sig.RetType != null && sig.RetType.ElementType != ElementType.Void)
                                Push(Classify(sig.RetType));
                        }
                        else { st.Clear(); Push(NumKind.Unknown); }
                        break;
                    }
                case Code.Calli:
                    {
                        var sig = instr.Operand as MethodSig;
                        if (sig != null)
                        {
                            Pops(sig.Params.Count); Pop(); // function pointer
                            if (sig.RetType != null && sig.RetType.ElementType != ElementType.Void)
                                Push(Classify(sig.RetType));
                        }
                        else { st.Clear(); Push(NumKind.Unknown); }
                        break;
                    }
                case Code.Newobj:
                    {
                        var im = instr.Operand as IMethod;
                        var sig = im != null ? im.MethodSig : null;
                        if (sig != null) Pops(sig.Params.Count);
                        else st.Clear();
                        Push(NumKind.Other);
                        break;
                    }
                case Code.Conv_I1:
                case Code.Conv_I2:
                case Code.Conv_I4:
                case Code.Conv_U1:
                case Code.Conv_U2:
                case Code.Conv_U4:
                    Pop(); Push(NumKind.I4); break;
                case Code.Conv_I8:
                case Code.Conv_U8:
                case Code.Conv_I:
                case Code.Conv_U:
                    Pop(); Push(NumKind.I8); break;
                case Code.Conv_R4:
                    Pop(); Push(NumKind.R4); break;
                case Code.Conv_R8:
                case Code.Conv_R_Un:
                    Pop(); Push(NumKind.R8); break;
                case Code.Add:
                case Code.Add_Ovf:
                case Code.Add_Ovf_Un:
                case Code.Sub:
                case Code.Sub_Ovf:
                case Code.Sub_Ovf_Un:
                case Code.Mul:
                case Code.Mul_Ovf:
                case Code.Mul_Ovf_Un:
                case Code.Div:
                case Code.Div_Un:
                case Code.Rem:
                case Code.Rem_Un:
                case Code.And:
                case Code.Or:
                case Code.Xor:
                    {
                        var b = Pop(); var a = Pop();
                        Push(Combine(a, b));
                        break;
                    }
                case Code.Shl:
                case Code.Shr:
                case Code.Shr_Un:
                    {
                        Pop(); var a = Pop();
                        Push(IsInt(a) || IsFloat(a) ? a : NumKind.Unknown);
                        break;
                    }
                case Code.Neg:
                case Code.Not:
                    {
                        var a = Pop();
                        Push(IsInt(a) || IsFloat(a) ? a : NumKind.Unknown);
                        break;
                    }
                case Code.Dup:
                    Push(st.Count > 0 ? st[st.Count - 1] : NumKind.Unknown); break;
                case Code.Pop:
                case Code.Stloc:
                case Code.Stloc_S:
                case Code.Stloc_0:
                case Code.Stloc_1:
                case Code.Stloc_2:
                case Code.Stloc_3:
                case Code.Starg:
                case Code.Starg_S:
                    Pop(); break;
                case Code.Box:
                    Pop(); Push(NumKind.Other); break;
                case Code.Unbox:
                    Pop(); Push(NumKind.Other); break;
                case Code.Unbox_Any:
                    Pop(); Push(Classify(instr.Operand as TypeSig)); break;
                case Code.Castclass:
                case Code.Isinst:
                case Code.Newarr:
                    Pop(); Push(NumKind.Other); break;
                case Code.Ldobj:
                    Pop(); Push(Classify(instr.Operand as TypeSig)); break;
                case Code.Stobj:
                    Pops(2); break;
                case Code.Cpobj:
                    Pops(2); break;
                case Code.Initobj:
                    Pop(); break;
                case Code.Cpblk:
                case Code.Initblk:
                    Pops(3); break;
                case Code.Mkrefany:
                    Pop(); Push(NumKind.Other); break;
                case Code.Refanytype:
                    Pop(); Push(NumKind.I4); break;
                case Code.Refanyval:
                    Pop(); Push(Classify(instr.Operand as TypeSig)); break;
                case Code.Throw:
                case Code.Rethrow:
                    if (c == Code.Throw) Pop();
                    st.Clear();
                    break;
                case Code.Ret:
                    break;
                case Code.Leave:
                case Code.Leave_S:
                    st.Clear();
                    break;
                case Code.Brfalse:
                case Code.Brfalse_S:
                case Code.Brtrue:
                case Code.Brtrue_S:
                case Code.Switch:
                    Pop(); break;
                case Code.Beq:
                case Code.Beq_S:
                case Code.Bge:
                case Code.Bge_S:
                case Code.Bge_Un:
                case Code.Bge_Un_S:
                case Code.Bgt:
                case Code.Bgt_S:
                case Code.Bgt_Un:
                case Code.Bgt_Un_S:
                case Code.Ble:
                case Code.Ble_S:
                case Code.Ble_Un:
                case Code.Ble_Un_S:
                case Code.Blt:
                case Code.Blt_S:
                case Code.Blt_Un:
                case Code.Blt_Un_S:
                case Code.Bne_Un:
                case Code.Bne_Un_S:
                    Pops(2); break;
                case Code.Br:
                case Code.Br_S:
                case Code.Nop:
                    break;
                default:
                    // Unknown/opaque opcode: degrade kinds but keep the stack
                    // height as-is (merges will poison divergent blocks).
                    for (int q = 0; q < st.Count; q++) st[q] = NumKind.Unknown;
                    break;
            }
            return st;
        }
    }
}
