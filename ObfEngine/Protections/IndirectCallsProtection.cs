using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;

namespace ObfEngine.Protections
{
    /// <summary>
    /// Turns direct call/callvirt instructions into delegate calls. A delegate type
    /// (with the exact signature) is generated per call shape; the delegate instance
    /// is created once at startup and stored in a static field.
    /// </summary>
    public class IndirectCallsProtection : ProtectionBase
    {
        private readonly DelegateFactory factory;

        public IndirectCallsProtection(Ctx ctx, ObfuscationReport report) : base(ctx, report)
        {
            factory = new DelegateFactory(ctx);
        }

        public override void Run()
        {
            foreach (var m in EnumerateMethods())
            {
                if (!Eligible(m)) continue;
                var ins = m.Body.Instructions;
                foreach (var instr in ins.ToArray())
                {
                    if (instr.OpCode.Code != Code.Call && instr.OpCode.Code != Code.Callvirt)
                        continue;
                    var method = instr.Operand as IMethod;
                    if (method == null) continue;               // generic MethodSpec
                    if (!method.MethodSig.HasThis && instr.OpCode.Code == Code.Callvirt)
                        continue;

                    MethodDef mdef = method as MethodDef;
                    if (mdef != null && (ctx.GeneratedMethods.Contains(mdef) || ctx.SkipMethods.Contains(mdef)))
                        continue;
                    if (mdef != null && ctx.VirtualizedMethods.Contains(mdef))
                        continue;

                    if (!ctx.Options.IndirectCallsIncludeExternal && mdef == null)
                        continue;
                    if (IsCorLib(method))
                        continue;

                    if (!TryGetDeclaringType(method, out ITypeDefOrRef declType))
                        continue;
                    if (IsValueType(declType))
                        continue;

                    if (method.Name == ".ctor" || method.Name == ".cctor")
                        continue;
                    if (mdef != null && (mdef.IsAbstract || mdef.GenericParameters.Count > 0))
                        continue;
                    if (mdef != null && mdef.DeclaringType != null && mdef.DeclaringType.GenericParameters.Count > 0)
                        continue;
                    if (method.MethodSig.IsVarArg || method.MethodSig.ExplicitThis)
                        continue;
                    if (IsInterfaceType(declType))
                        continue; // open delegates over interface methods are unreliable

                    bool instance = method.MethodSig.HasThis;
                    var paramTypes = new List<TypeSig>();
                    if (instance)
                        paramTypes.Add(declType.ToTypeSig());

                    bool supported = true;
                    foreach (var p in method.MethodSig.Params)
                    {
                        if (!IsSupportedType(p)) { supported = false; break; }
                        paramTypes.Add(p);
                    }
                    if (!supported) continue;
                    if (!IsSupportedType(method.MethodSig.RetType)) continue;

                    TypeDef delType;
                    FieldDef field;
                    try
                    {
                        delType = factory.Create(paramTypes, method.MethodSig.RetType, out field);
                    }
                    catch
                    {
                        continue;
                    }

                    ctx.Bindings.Add(new BindingReq
                    {
                        MethodOperand = method,
                        DelType = delType,
                        Field = field,
                    });

                    Rewrite(m, instr, delType, field, paramTypes);
                    report.IndirectCallSites++;
                }
            }
        }

        private void Rewrite(MethodDef m, Instruction instr, TypeDef delType, FieldDef field, List<TypeSig> paramTypes)
        {
            int n = paramTypes.Count;
            var locals = new Local[n];
            for (int i = 0; i < n; i++)
                locals[i] = m.Body.AddLocal(paramTypes[i]);

            // The whole sequence replaces the call in place so that branches
            // targeting the call instruction still execute the argument stores.
            var invoke = delType.Methods.First(x => x.Name == "Invoke");
            var seq = new List<Instruction>();
            for (int i = n - 1; i >= 0; i--)
                seq.Add(Il.I(OpCodes.Stloc, locals[i]));
            seq.Add(Il.I(OpCodes.Ldsfld, field));
            for (int i = 0; i < n; i++)
                seq.Add(Il.I(OpCodes.Ldloc, locals[i]));
            seq.Add(Il.I(OpCodes.Callvirt, invoke));
            m.Body.ReplaceKeepTarget(instr, seq.ToArray());
        }

        private bool IsInterfaceType(ITypeDefOrRef t)
        {
            var td = t as TypeDef;
            if (td != null) return td.IsInterface;
            var tr = t as TypeRef;
            if (tr != null)
            {
                try
                {
                    var r = tr.ResolveTypeDef();
                    return r != null && r.IsInterface;
                }
                catch { return false; }
            }
            return false;
        }

        private bool TryGetDeclaringType(IMethod method, out ITypeDefOrRef declType)
        {
            declType = null;
            if (method is MethodDef md)
            {
                declType = md.DeclaringType;
                return declType != null;
            }
            if (method is MemberRef mr)
            {
                declType = mr.DeclaringType as ITypeDefOrRef;
                return declType != null;
            }
            return false;
        }

        private bool IsValueType(ITypeDefOrRef t)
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

        private static bool IsSupportedType(TypeSig t)
        {
            if (t == null) return false;
            if (t.IsByRef || t.IsPointer) return false;
            if (t is FnPtrSig) return false;
            if (t is GenericParam) return false;
            if (t is GenericInstSig) return false;
            if (t is ModifierSig) return false;
            return true;
        }
    }
}
