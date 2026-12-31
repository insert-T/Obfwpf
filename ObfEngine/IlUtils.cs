using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;

namespace ObfEngine
{
    public static class Il
    {
        public static Local AddLocal(this CilBody body, TypeSig type)
        {
            var l = new Local(type);
            body.Variables.Add(l);
            return l;
        }

        public static Instruction I(OpCode op, object operand = null)
        {
            if (operand == null) return Instruction.Create(op);
            if (operand is byte b) return Instruction.Create(op, b);
            if (operand is sbyte sb) return Instruction.Create(op, sb);
            if (operand is short sh) return Instruction.Create(op, sh);
            if (operand is ushort ush) return Instruction.Create(op, ush);
            if (operand is int i) return Instruction.Create(op, i);
            if (operand is long l) return Instruction.Create(op, l);
            if (operand is float f) return Instruction.Create(op, f);
            if (operand is double d) return Instruction.Create(op, d);
            if (operand is string str) return Instruction.Create(op, str);
            if (operand is Instruction ins) return Instruction.Create(op, ins);
            if (operand is IList<Instruction> list) return Instruction.Create(op, list);
            if (operand is IMethod m) return Instruction.Create(op, m);
            if (operand is IField fd) return Instruction.Create(op, fd);
            if (operand is ITypeDefOrRef t) return Instruction.Create(op, t);
            if (operand is TypeSig ts)
            {
                // The dnlib writer cannot tokenize a bare TypeSig operand for
                // InlineType opcodes (box/unbox.any/castclass/...): it casts
                // the operand to TypeSpec and throws InvalidCastException for
                // ValueTypeSig/ClassSig. Convert to a real token operand.
                var ti = Instruction.Create(OpCodes.Nop);
                ti.OpCode = op;
                ti.Operand = ToTokenOperand(ts);
                return ti;
            }
            if (operand is Local loc) return Instruction.Create(op, loc);
            if (operand is Parameter par) return Instruction.Create(op, par);
            if (operand is MethodDef md) return Instruction.Create(op, md);
            if (operand is FieldDef fld) return Instruction.Create(op, fld);
            if (operand is TypeDef td) return Instruction.Create(op, td);
            throw new ArgumentException("Unsupported IL operand type: " + operand.GetType().FullName);
        }

        public static Instruction I(OpCode op, byte operand)
        {
            return Instruction.Create(op, operand);
        }

        public static void InsertBefore(this CilBody body, Instruction target, params Instruction[] items)
        {
            int i = body.Instructions.IndexOf(target);
            if (i < 0) throw new ArgumentException("target not in body");
            for (int k = items.Length - 1; k >= 0; k--)
                body.Instructions.Insert(i, items[k]);
        }

        public static void InsertAfter(this CilBody body, Instruction target, params Instruction[] items)
        {
            int i = body.Instructions.IndexOf(target);
            if (i < 0) throw new ArgumentException("target not in body");
            for (int k = 0; k < items.Length; k++)
                body.Instructions.Insert(i + 1 + k, items[k]);
        }

        /// <summary>
        /// Replaces an instruction but keeps the old instruction object as the first
        /// replacement, so any branch that targeted it stays valid.
        /// </summary>
        public static void ReplaceKeepTarget(this CilBody body, Instruction old, params Instruction[] items)
        {
            if (items == null || items.Length == 0)
            {
                body.Instructions.Remove(old);
                return;
            }
            old.OpCode = items[0].OpCode;
            old.Operand = items[0].Operand;
            int i = body.Instructions.IndexOf(old);
            for (int k = 1; k < items.Length; k++)
                body.Instructions.Insert(i + k, items[k]);
        }

        /// <summary>
        /// Converts a TypeSig into an operand the dnlib writer can tokenize
        /// for InlineType opcodes: corlib types -> their TypeRef, plain
        /// class/valuetype sigs -> their TypeDef/TypeRef, everything else
        /// (generic instantiations, arrays, ...) -> a TypeSpecUser.
        /// </summary>
        public static object ToTokenOperand(TypeSig ts)
        {
            if (ts == null) return null;
            var cor = ts as CorLibTypeSig;
            if (cor != null) return cor.TypeRef;
            var tdor = dnlib.DotNet.Extensions.TryGetTypeDefOrRef(ts);
            if (tdor != null) return tdor;
            var spec = dnlib.DotNet.Extensions.TryGetTypeSpec(ts);
            if (spec != null) return spec;
            return new TypeSpecUser(ts);
        }

        public static TypeSig SigOf(ITypeDefOrRef t)
        {
            return t.ToTypeSig();
        }
    }

    public sealed class IlBuilder
    {
        public readonly MethodDef Method;
        public readonly CilBody Body;
        public readonly IList<Instruction> Ins;

        public IlBuilder(MethodDef method)
        {
            Method = method;
            Body = method.Body = new CilBody();
            Ins = Body.Instructions;
        }

        public Local AddLocal(TypeSig type)
        {
            return Body.AddLocal(type);
        }

        public Instruction Emit(OpCode op, object operand = null)
        {
            var i = Il.I(op, operand);
            Ins.Add(i);
            return i;
        }

        public Instruction Emit(OpCode op, byte operand)
        {
            var i = Instruction.Create(op, operand);
            Ins.Add(i);
            return i;
        }

        public Instruction Emit(Instruction i)
        {
            Ins.Add(i);
            return i;
        }

        public Instruction EmitLabel()
        {
            var i = Instruction.Create(OpCodes.Nop);
            Ins.Add(i);
            return i;
        }
    }
}
