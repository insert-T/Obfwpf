using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;

namespace ObfEngine
{
    /// <summary>
    /// Injects the embedded runtime: a boot type with a reflection-only loader,
    /// the runtime assembly as a manifest resource, delegate bindings and the
    /// module initializer that starts everything.
    /// </summary>
    public class RuntimeInjector
    {
        private readonly Ctx ctx;

        private MemberRefUser mGetMethod;
        private MemberRefUser mGetTypeFromHandle;
        private MemberRefUser mGetFieldFromHandle;
        private MemberRefUser mInvoke;
        private TypeRef tObject;
        private TypeRef tExceptionType;
        private readonly List<ExceptionHandler> bootHandlers = new List<ExceptionHandler>();

        // Wraps emitted IL in try/catch(Exception). One failing reflective
        // binding (Mono/Unity quirks included) must never abort the whole
        // boot sequence or kill the host plugin's module initializer.
        private void EmitProtected(IlBuilder b, Action body)
        {
            // csc-style layout (the verifier rejects leave outside EH regions
            // and branches exiting a try):
            //   tryStart: nop; body; leave after     <- leave inside try
            //   handler:  pop; leave after           <- TryEnd == HandlerStart
            //   after:    nop
            var tryStart = Instruction.Create(OpCodes.Nop);
            b.Ins.Add(tryStart);
            body();
            var after = Instruction.Create(OpCodes.Nop);
            b.Ins.Add(Instruction.Create(OpCodes.Leave, after));
            var pop = Instruction.Create(OpCodes.Pop);
            b.Ins.Add(pop);
            b.Ins.Add(Instruction.Create(OpCodes.Leave, after));
            b.Ins.Add(after);
            bootHandlers.Add(new ExceptionHandler
            {
                TryStart = tryStart,
                TryEnd = pop,
                HandlerType = ExceptionHandlerType.Catch,
                HandlerStart = pop,
                HandlerEnd = after,
                CatchType = tExceptionType
            });
        }

        public RuntimeInjector(Ctx c)
        {
            ctx = c;
        }

        public void Inject()
        {
            var module = ctx.Module;
            var cor = module.CorLibTypes;

            var boot = new TypeDefUser(ctx.GeneratedNamespace, ctx.UniqueName("B"), ctx.CorType("System", "Object"));
            boot.Attributes = TypeAttributes.Class | TypeAttributes.NotPublic | TypeAttributes.Abstract |
                              TypeAttributes.Sealed | TypeAttributes.AutoLayout | TypeAttributes.AnsiClass |
                              TypeAttributes.BeforeFieldInit;
            var m = new MethodDefUser("Boot",
                MethodSig.CreateStatic(cor.Void),
                MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.HideBySig);
            boot.Methods.Add(m);
            module.Types.Add(boot);
            ctx.GeneratedTypes.Add(boot);
            ctx.GeneratedMethods.Add(m);
            ctx.BootType = boot;
            ctx.BootMethod = m;

            var b = new IlBuilder(m);

            TypeRef tAssembly = ctx.CorType("System.Reflection", "Assembly");
            TypeRef tStream = ctx.CorType("System.IO", "Stream");
            TypeRef tMemoryStream = ctx.CorType("System.IO", "MemoryStream");
            TypeRef tType = ctx.CorType("System", "Type");
            TypeRef tMethodBase = ctx.CorType("System.Reflection", "MethodBase");
            TypeRef tMethodInfo = ctx.CorType("System.Reflection", "MethodInfo");
            TypeRef tFieldInfo = ctx.CorType("System.Reflection", "FieldInfo");
            TypeRef tModule = ctx.CorType("System.Reflection", "Module");
            tObject = ctx.CorType("System", "Object");
            tExceptionType = ctx.CorType("System", "Exception");
            bootHandlers.Clear();
            TypeSig sigObjectArray = new SZArraySig(tObject.ToTypeSig());
            TypeRef tString = ctx.CorType("System", "String");
            TypeRef tBoolean = ctx.CorType("System", "Boolean");
            TypeRef tInt32 = ctx.CorType("System", "Int32");
            TypeRef tHandleMethod = ctx.CorType("System", "RuntimeMethodHandle");
            TypeRef tHandleType = ctx.CorType("System", "RuntimeTypeHandle");
            TypeRef tHandleField = ctx.CorType("System", "RuntimeFieldHandle");

            MemberRefUser mGetExec = ctx.CorMethod("System.Reflection", "Assembly", "GetExecutingAssembly", MethodSig.CreateStatic(tAssembly.ToTypeSig()));
            MemberRefUser mGetRes = ctx.CorMethod("System.Reflection", "Assembly", "GetManifestResourceStream", MethodSig.CreateInstance(tStream.ToTypeSig(), cor.String));
            MemberRefUser mMemCtor = ctx.CorMethod("System.IO", "MemoryStream", ".ctor", MethodSig.CreateInstance(cor.Void));
            MemberRefUser mCopyTo = ctx.CorMethod("System.IO", "Stream", "CopyTo", MethodSig.CreateInstance(cor.Void, tStream.ToTypeSig()));
            MemberRefUser mToArray = ctx.CorMethod("System.IO", "MemoryStream", "ToArray", MethodSig.CreateInstance(new SZArraySig(cor.Byte)));
            MemberRefUser mLoad = ctx.CorMethod("System.Reflection", "Assembly", "Load", MethodSig.CreateStatic(tAssembly.ToTypeSig(), new SZArraySig(cor.Byte)));
            MemberRefUser mGetType = ctx.CorMethod("System.Reflection", "Assembly", "GetType", MethodSig.CreateInstance(tType.ToTypeSig(), cor.String, cor.Boolean));
            mGetMethod = ctx.CorMethod("System", "Type", "GetMethod", MethodSig.CreateInstance(tMethodInfo.ToTypeSig(), cor.String, new ValueTypeSig(ctx.CorType("System.Reflection", "BindingFlags"))));
            mInvoke = ctx.CorMethod("System.Reflection", "MethodInfo", "Invoke", MethodSig.CreateInstance(cor.Object, cor.Object, sigObjectArray));
            MemberRefUser mGetMethodFromHandle = ctx.CorMethod("System.Reflection", "MethodBase", "GetMethodFromHandle", MethodSig.CreateStatic(tMethodBase.ToTypeSig(), new ValueTypeSig(tHandleMethod)));
            mGetTypeFromHandle = ctx.CorMethod("System", "Type", "GetTypeFromHandle", MethodSig.CreateStatic(tType.ToTypeSig(), new ValueTypeSig(tHandleType)));
            mGetFieldFromHandle = ctx.CorMethod("System.Reflection", "FieldInfo", "GetFieldFromHandle", MethodSig.CreateStatic(tFieldInfo.ToTypeSig(), new ValueTypeSig(tHandleField)));
            MemberRefUser mManifestModule = ctx.CorMethod("System.Reflection", "Assembly", "get_ManifestModule", MethodSig.CreateInstance(tModule.ToTypeSig()));
            MemberRefUser mGetMethodFromHandle2 = ctx.CorMethod("System.Reflection", "MethodBase", "GetMethodFromHandle", MethodSig.CreateStatic(tMethodBase.ToTypeSig(), new ValueTypeSig(tHandleMethod), new ValueTypeSig(tHandleType)));
            MemberRefUser mGetFieldFromHandle2 = ctx.CorMethod("System.Reflection", "FieldInfo", "GetFieldFromHandle", MethodSig.CreateStatic(tFieldInfo.ToTypeSig(), new ValueTypeSig(tHandleField), new ValueTypeSig(tHandleType)));
            MemberRefUser mTypeAssembly = ctx.CorMethod("System", "Type", "get_Assembly", MethodSig.CreateInstance(tAssembly.ToTypeSig()));
            MemberRefUser mGetResNames = ctx.CorMethod("System.Reflection", "Assembly", "GetManifestResourceNames", MethodSig.CreateInstance(new SZArraySig(cor.String)));
            MemberRefUser mStringEndsWith = ctx.CorMethod("System", "String", "EndsWith", MethodSig.CreateInstance(cor.Boolean, cor.String));
            MemberRefUser mGetTypes = ctx.CorMethod("System.Reflection", "Assembly", "GetTypes", MethodSig.CreateInstance(new SZArraySig(tType.ToTypeSig())));
            MemberRefUser mTypeName = ctx.CorMethod("System", "Type", "get_Name", MethodSig.CreateInstance(cor.String));
            MemberRefUser mStringEquality = ctx.CorMethod("System", "String", "op_Equality", MethodSig.CreateStatic(cor.Boolean, cor.String, cor.String));

            var locAsm = b.AddLocal(tAssembly.ToTypeSig());
            var locStream = b.AddLocal(tStream.ToTypeSig());
            var locMs = b.AddLocal(tMemoryStream.ToTypeSig());
            var locRaw = b.AddLocal(new SZArraySig(cor.Byte));
            var locRt = b.AddLocal(tAssembly.ToTypeSig());
            var locBt = b.AddLocal(tType.ToTypeSig());
            var locBind = b.AddLocal(tMethodInfo.ToTypeSig());
            var locBindRt = b.AddLocal(tMethodInfo.ToTypeSig());
            var locBindNative = b.AddLocal(tMethodInfo.ToTypeSig());
            var locSetCode = b.AddLocal(tMethodInfo.ToTypeSig());
            var locBindVm = b.AddLocal(tMethodInfo.ToTypeSig());
            var locInit = b.AddLocal(tMethodInfo.ToTypeSig());
            var locArr = b.AddLocal(sigObjectArray);
            var locNames = b.AddLocal(new SZArraySig(cor.String));
            var locTypes = b.AddLocal(new SZArraySig(tType.ToTypeSig()));
            var locIdx = b.AddLocal(tInt32.ToTypeSig());
            var locTmpStr = b.AddLocal(cor.String);
            var locTmpType = b.AddLocal(tType.ToTypeSig());

            // Whole boot runs under a catch-all: a failure here must never
            // propagate out of <Module>..cctor and kill the host plugin.
            var endNop = Instruction.Create(OpCodes.Nop);
            var outerStart = b.Emit(OpCodes.Nop);

            // Own assembly via ldtoken (GetExecutingAssembly is unreliable
            // under some loaders, e.g. BepInEx/MonoMod in Unity).
            b.Emit(OpCodes.Ldtoken, boot);
            b.Emit(OpCodes.Call, mGetTypeFromHandle);
            b.Emit(OpCodes.Callvirt, mTypeAssembly);
            b.Emit(OpCodes.Stloc, locAsm);

            b.Emit(OpCodes.Ldloc, locAsm);
            b.Emit(OpCodes.Ldstr, "ObfRuntime.g.dll");
            b.Emit(OpCodes.Callvirt, mGetRes);
            b.Emit(OpCodes.Stloc, locStream);

            var haveStream = Instruction.Create(OpCodes.Nop);
            b.Emit(OpCodes.Ldloc, locStream);
            b.Emit(OpCodes.Brtrue, haveStream);
            // Fallback: find the runtime resource by suffix among all names.
            var resLoopEntry = Instruction.Create(OpCodes.Nop);
            var resNext = Instruction.Create(OpCodes.Nop);
            var resDone = Instruction.Create(OpCodes.Nop);
            b.Emit(OpCodes.Ldloc, locAsm);
            b.Emit(OpCodes.Callvirt, mGetResNames);
            b.Emit(OpCodes.Stloc, locNames);
            b.Emit(OpCodes.Ldc_I4_0);
            b.Emit(OpCodes.Stloc, locIdx);
            b.Ins.Add(resLoopEntry);
            b.Emit(OpCodes.Ldloc, locIdx);
            b.Emit(OpCodes.Ldloc, locNames);
            b.Emit(OpCodes.Ldlen);
            b.Emit(OpCodes.Conv_I4);
            b.Emit(OpCodes.Bge, resDone);
            b.Emit(OpCodes.Ldloc, locNames);
            b.Emit(OpCodes.Ldloc, locIdx);
            b.Emit(OpCodes.Ldelem_Ref);
            b.Emit(OpCodes.Stloc, locTmpStr);
            b.Emit(OpCodes.Ldloc, locTmpStr);
            b.Emit(OpCodes.Ldstr, "ObfRuntime.g.dll");
            b.Emit(OpCodes.Callvirt, mStringEndsWith);
            b.Emit(OpCodes.Brfalse, resNext);
            b.Emit(OpCodes.Ldloc, locAsm);
            b.Emit(OpCodes.Ldloc, locTmpStr);
            b.Emit(OpCodes.Callvirt, mGetRes);
            b.Emit(OpCodes.Stloc, locStream);
            b.Emit(OpCodes.Br, resDone);
            b.Ins.Add(resNext);
            b.Emit(OpCodes.Ldloc, locIdx);
            b.Emit(OpCodes.Ldc_I4_1);
            b.Emit(OpCodes.Add);
            b.Emit(OpCodes.Stloc, locIdx);
            b.Emit(OpCodes.Br, resLoopEntry);
            b.Ins.Add(resDone);
            b.Emit(OpCodes.Ldloc, locStream);
            b.Emit(OpCodes.Brtrue, haveStream);
            b.Emit(OpCodes.Leave, endNop);
            b.Ins.Add(haveStream);

            b.Emit(OpCodes.Newobj, mMemCtor);
            b.Emit(OpCodes.Stloc, locMs);
            b.Emit(OpCodes.Ldloc, locStream);
            b.Emit(OpCodes.Ldloc, locMs);
            b.Emit(OpCodes.Callvirt, mCopyTo);

            b.Emit(OpCodes.Ldloc, locMs);
            b.Emit(OpCodes.Callvirt, mToArray);
            b.Emit(OpCodes.Stloc, locRaw);

            b.Emit(OpCodes.Ldloc, locRaw);
            b.Emit(OpCodes.Call, mLoad);
            b.Emit(OpCodes.Stloc, locRt);

            var haveRt = Instruction.Create(OpCodes.Nop);
            b.Emit(OpCodes.Ldloc, locRt);
            b.Emit(OpCodes.Brtrue, haveRt);
            b.Emit(OpCodes.Leave, endNop);
            b.Ins.Add(haveRt);

            b.Emit(OpCodes.Ldloc, locRt);
            b.Emit(OpCodes.Ldstr, "ObfRuntime.Bootstrap");
            b.Emit(OpCodes.Ldc_I4_0);
            b.Emit(OpCodes.Callvirt, mGetType);
            b.Emit(OpCodes.Stloc, locBt);

            var haveBt = Instruction.Create(OpCodes.Nop);
            b.Emit(OpCodes.Ldloc, locBt);
            b.Emit(OpCodes.Brtrue, haveBt);
            // Fallback: scan runtime types by simple name.
            var typeLoopEntry = Instruction.Create(OpCodes.Nop);
            var typeNext = Instruction.Create(OpCodes.Nop);
            var typeDone = Instruction.Create(OpCodes.Nop);
            b.Emit(OpCodes.Ldloc, locRt);
            b.Emit(OpCodes.Callvirt, mGetTypes);
            b.Emit(OpCodes.Stloc, locTypes);
            b.Emit(OpCodes.Ldc_I4_0);
            b.Emit(OpCodes.Stloc, locIdx);
            b.Ins.Add(typeLoopEntry);
            b.Emit(OpCodes.Ldloc, locIdx);
            b.Emit(OpCodes.Ldloc, locTypes);
            b.Emit(OpCodes.Ldlen);
            b.Emit(OpCodes.Conv_I4);
            b.Emit(OpCodes.Bge, typeDone);
            b.Emit(OpCodes.Ldloc, locTypes);
            b.Emit(OpCodes.Ldloc, locIdx);
            b.Emit(OpCodes.Ldelem_Ref);
            b.Emit(OpCodes.Stloc, locTmpType);
            b.Emit(OpCodes.Ldloc, locTmpType);
            b.Emit(OpCodes.Callvirt, mTypeName);
            b.Emit(OpCodes.Stloc, locTmpStr);
            b.Emit(OpCodes.Ldloc, locTmpStr);
            b.Emit(OpCodes.Ldstr, "Bootstrap");
            b.Emit(OpCodes.Call, mStringEquality);
            b.Emit(OpCodes.Brfalse, typeNext);
            b.Emit(OpCodes.Ldloc, locTmpType);
            b.Emit(OpCodes.Stloc, locBt);
            b.Emit(OpCodes.Br, typeDone);
            b.Ins.Add(typeNext);
            b.Emit(OpCodes.Ldloc, locIdx);
            b.Emit(OpCodes.Ldc_I4_1);
            b.Emit(OpCodes.Add);
            b.Emit(OpCodes.Stloc, locIdx);
            b.Emit(OpCodes.Br, typeLoopEntry);
            b.Ins.Add(typeDone);
            b.Ins.Add(haveBt);
            var proceedBt = Instruction.Create(OpCodes.Nop);
            b.Emit(OpCodes.Ldloc, locBt);
            b.Emit(OpCodes.Brtrue, proceedBt);
            b.Emit(OpCodes.Leave, endNop);
            b.Ins.Add(proceedBt);

            int bindingFlags = 16 | 32 | 8;

            EmitGetMethod(b, locBt, locBind, "Bind", bindingFlags);
            EmitGetMethod(b, locBt, locBindRt, "BindRuntime", bindingFlags);
            EmitGetMethod(b, locBt, locBindNative, "BindNative", bindingFlags);
            EmitGetMethod(b, locBt, locSetCode, "SetCode", bindingFlags);
            EmitGetMethod(b, locBt, locBindVm, "BindVm", bindingFlags);
            EmitGetMethod(b, locBt, locInit, "Init", bindingFlags);

            foreach (var req in ctx.Bindings)
            {
                var reqCopy = req;
                EmitProtected(b, () =>
                {
                    b.Emit(OpCodes.Ldc_I4_3);
                    b.Emit(OpCodes.Newarr, tObject);
                    b.Emit(OpCodes.Stloc, locArr);

                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Ldc_I4_0);
                    b.Emit(OpCodes.Ldtoken, reqCopy.MethodOperand);
                    b.Emit(OpCodes.Call, mGetMethodFromHandle);
                    b.Emit(OpCodes.Stelem_Ref);

                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Ldc_I4_1);
                    b.Emit(OpCodes.Ldtoken, reqCopy.DelType);
                    b.Emit(OpCodes.Call, mGetTypeFromHandle);
                    b.Emit(OpCodes.Stelem_Ref);

                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Ldc_I4_2);
                    b.Emit(OpCodes.Ldtoken, reqCopy.Field);
                    b.Emit(OpCodes.Call, mGetFieldFromHandle);
                    b.Emit(OpCodes.Stelem_Ref);

                    b.Emit(OpCodes.Ldloc, locBind);
                    b.Emit(OpCodes.Ldnull);
                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Callvirt, mInvoke);
                    b.Emit(OpCodes.Pop);
                });
            }

            if (ctx.VmRunnerType != null && ctx.VmRunnerField != null)
                EmitProtected(b, () => EmitRuntimeBinding(b, locArr, locBindRt, "ObfRuntime.Bootstrap", "RunVm", ctx.VmRunnerType, ctx.VmRunnerField));

            if (ctx.TickType != null && ctx.TickField != null)
                EmitProtected(b, () => EmitRuntimeBinding(b, locArr, locBindRt, "ObfRuntime.Bootstrap", "Tick", ctx.TickType, ctx.TickField));

            foreach (var req in ctx.Codes)
            {
                var reqCopy = req;
                EmitProtected(b, () =>
                {
                    b.Emit(OpCodes.Ldc_I4_2);
                    b.Emit(OpCodes.Newarr, tObject);
                    b.Emit(OpCodes.Stloc, locArr);

                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Ldc_I4_0);
                    b.Emit(OpCodes.Ldtoken, reqCopy.Field);
                    b.Emit(OpCodes.Call, mGetFieldFromHandle);
                    b.Emit(OpCodes.Stelem_Ref);

                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Ldc_I4_1);
                    b.Emit(OpCodes.Ldstr, reqCopy.Base64);
                    b.Emit(OpCodes.Stelem_Ref);

                    b.Emit(OpCodes.Ldloc, locSetCode);
                    b.Emit(OpCodes.Ldnull);
                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Callvirt, mInvoke);
                    b.Emit(OpCodes.Pop);
                });
            }

            foreach (var req in ctx.Natives)
            {
                var reqCopy = req;
                EmitProtected(b, () =>
                {
                    b.Emit(OpCodes.Ldc_I4_5);
                    b.Emit(OpCodes.Newarr, tObject);
                    b.Emit(OpCodes.Stloc, locArr);

                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Ldc_I4_0);
                    b.Emit(OpCodes.Ldc_I4, reqCopy.Id);
                    b.Emit(OpCodes.Box, tInt32);
                    b.Emit(OpCodes.Stelem_Ref);

                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Ldc_I4_1);
                    b.Emit(OpCodes.Ldtoken, reqCopy.DelType);
                    b.Emit(OpCodes.Call, mGetTypeFromHandle);
                    b.Emit(OpCodes.Stelem_Ref);

                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Ldc_I4_2);
                    b.Emit(OpCodes.Ldtoken, reqCopy.Field);
                    b.Emit(OpCodes.Call, mGetFieldFromHandle);
                    b.Emit(OpCodes.Stelem_Ref);

                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Ldc_I4_3);
                    b.Emit(OpCodes.Ldstr, reqCopy.DllEnc);
                    b.Emit(OpCodes.Stelem_Ref);

                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Ldc_I4_4);
                    b.Emit(OpCodes.Ldstr, reqCopy.EntryEnc);
                    b.Emit(OpCodes.Stelem_Ref);

                    b.Emit(OpCodes.Ldloc, locBindNative);
                    b.Emit(OpCodes.Ldnull);
                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Callvirt, mInvoke);
                    b.Emit(OpCodes.Pop);
                });
            }

            foreach (var req in ctx.VmBinds)
            {
                var reqCopy = req;
                EmitProtected(b, () =>
                {
                    b.Emit(OpCodes.Ldc_I4_2);
                    b.Emit(OpCodes.Newarr, tObject);
                    b.Emit(OpCodes.Stloc, locArr);

                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Ldc_I4_0);
                    b.Emit(OpCodes.Ldc_I4, reqCopy.Index);
                    b.Emit(OpCodes.Box, tInt32);
                    b.Emit(OpCodes.Stelem_Ref);

                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Ldc_I4_1);
                    b.Emit(OpCodes.Ldtoken, reqCopy.Operand);
                    var vmMethod = reqCopy.Operand as IMethod;
                    var vmField = reqCopy.Operand as IField;
                    if (vmMethod != null)
                    {
                        if (NeedsDeclaringType(vmMethod.DeclaringType))
                        {
                            b.Emit(OpCodes.Ldtoken, vmMethod.DeclaringType);
                            b.Emit(OpCodes.Call, mGetMethodFromHandle2);
                        }
                        else
                            b.Emit(OpCodes.Call, mGetMethodFromHandle);
                    }
                    else if (vmField != null)
                    {
                        if (NeedsDeclaringType(vmField.DeclaringType))
                        {
                            b.Emit(OpCodes.Ldtoken, vmField.DeclaringType);
                            b.Emit(OpCodes.Call, mGetFieldFromHandle2);
                        }
                        else
                            b.Emit(OpCodes.Call, mGetFieldFromHandle);
                    }
                    else
                        b.Emit(OpCodes.Call, mGetTypeFromHandle);
                    b.Emit(OpCodes.Stelem_Ref);

                    b.Emit(OpCodes.Ldloc, locBindVm);
                    b.Emit(OpCodes.Ldnull);
                    b.Emit(OpCodes.Ldloc, locArr);
                    b.Emit(OpCodes.Callvirt, mInvoke);
                    b.Emit(OpCodes.Pop);
                });
            }

            EmitProtected(b, () =>
            {
                b.Emit(OpCodes.Ldc_I4_3);
                b.Emit(OpCodes.Newarr, tObject);
                b.Emit(OpCodes.Stloc, locArr);

                b.Emit(OpCodes.Ldloc, locArr);
                b.Emit(OpCodes.Ldc_I4_0);
                b.Emit(OpCodes.Ldloc, locAsm);
                b.Emit(OpCodes.Stelem_Ref);

                b.Emit(OpCodes.Ldloc, locArr);
                b.Emit(OpCodes.Ldc_I4_1);
                b.Emit(OpCodes.Ldloc, locAsm);
                b.Emit(OpCodes.Callvirt, mManifestModule);
                b.Emit(OpCodes.Stelem_Ref);

                b.Emit(OpCodes.Ldloc, locArr);
                b.Emit(OpCodes.Ldc_I4_2);
                b.Emit(OpCodes.Ldc_I4, ctx.Flags);
                b.Emit(OpCodes.Box, tInt32);
                b.Emit(OpCodes.Stelem_Ref);

                b.Emit(OpCodes.Ldloc, locInit);
                b.Emit(OpCodes.Ldnull);
                b.Emit(OpCodes.Ldloc, locArr);
                b.Emit(OpCodes.Callvirt, mInvoke);
                b.Emit(OpCodes.Pop);
            });

            b.Emit(OpCodes.Leave, endNop);
            var popEx = b.Emit(OpCodes.Pop);
            b.Emit(OpCodes.Leave, endNop);
            b.Emit(endNop);
            b.Emit(OpCodes.Ret);
            var outerHandler = new ExceptionHandler
            {
                TryStart = outerStart,
                TryEnd = popEx,
                HandlerType = ExceptionHandlerType.Catch,
                HandlerStart = popEx,
                HandlerEnd = endNop,
                CatchType = tExceptionType
            };
            // EH order: nested (inner) entries must precede the entry whose
            // try contains them (outer handler last), matching csc output;
            // the CLR rejects the reverse order with InvalidProgramException.
            foreach (var h in bootHandlers) b.Body.ExceptionHandlers.Add(h);
            b.Body.ExceptionHandlers.Add(outerHandler);

            if (ctx.Options.EmbedRuntime && ctx.RuntimeBytes != null)
                module.Resources.Add(new EmbeddedResource("ObfRuntime.g.dll", ctx.RuntimeBytes, ManifestResourceAttributes.Private));

            if (ctx.Options.AntiPatch)
            {
                byte[] marker = new byte[16];
                ctx.Rnd.NextBytes(marker);
                ctx.PatchMarker = marker;
                byte[] guard = new byte[48];
                Array.Copy(marker, 0, guard, 0, 16);
                module.Resources.Add(new EmbeddedResource("ObfPatch.guard", guard, ManifestResourceAttributes.Private));
            }

            WireModuleInitializer(ctx, m);
        }

        private static bool NeedsDeclaringType(ITypeDefOrRef decl)
        {
            if (decl == null) return false;
            if (decl is TypeSpec) return true;
            string f = decl.FullName ?? "";
            return f.Contains("<") || f.Contains("`");
        }

        private void EmitGetMethod(IlBuilder b, Local typeLoc, Local dest, string name, int flags)
        {
            b.Emit(OpCodes.Ldloc, typeLoc);
            b.Emit(OpCodes.Ldstr, name);
            b.Emit(OpCodes.Ldc_I4, flags);
            b.Emit(OpCodes.Callvirt, mGetMethod);
            b.Emit(OpCodes.Stloc, dest);
        }

        private void EmitRuntimeBinding(IlBuilder b, Local arrLoc, Local bindRtLoc, string typeName, string methodName, TypeDef delType, FieldDef field)
        {
            b.Emit(OpCodes.Ldc_I4_4);
            b.Emit(OpCodes.Newarr, tObject);
            b.Emit(OpCodes.Stloc, arrLoc);

            b.Emit(OpCodes.Ldloc, arrLoc);
            b.Emit(OpCodes.Ldc_I4_0);
            b.Emit(OpCodes.Ldstr, typeName);
            b.Emit(OpCodes.Stelem_Ref);

            b.Emit(OpCodes.Ldloc, arrLoc);
            b.Emit(OpCodes.Ldc_I4_1);
            b.Emit(OpCodes.Ldstr, methodName);
            b.Emit(OpCodes.Stelem_Ref);

            b.Emit(OpCodes.Ldloc, arrLoc);
            b.Emit(OpCodes.Ldc_I4_2);
            b.Emit(OpCodes.Ldtoken, delType);
            b.Emit(OpCodes.Call, mGetTypeFromHandle);
            b.Emit(OpCodes.Stelem_Ref);

            b.Emit(OpCodes.Ldloc, arrLoc);
            b.Emit(OpCodes.Ldc_I4_3);
            b.Emit(OpCodes.Ldtoken, field);
            b.Emit(OpCodes.Call, mGetFieldFromHandle);
            b.Emit(OpCodes.Stelem_Ref);

            b.Emit(OpCodes.Ldloc, bindRtLoc);
            b.Emit(OpCodes.Ldnull);
            b.Emit(OpCodes.Ldloc, arrLoc);
            b.Emit(OpCodes.Callvirt, mInvoke);
            b.Emit(OpCodes.Pop);
        }

        private static void WireModuleInitializer(Ctx ctx, MethodDef boot)
        {
            var module = ctx.Module;
            TypeDef gt = module.GlobalType;
            if (gt == null)
            {
                foreach (var t in module.Types)
                {
                    if (t.IsGlobalModuleType) { gt = t; break; }
                }
            }
            if (gt == null)
            {
                gt = new TypeDefUser("", "<Module>");
                gt.Attributes = TypeAttributes.Class | TypeAttributes.NotPublic | TypeAttributes.AutoLayout | TypeAttributes.AnsiClass;
                module.Types.Add(gt);
            }

            MethodDef cctor = gt.FindStaticConstructor();
            if (cctor == null)
            {
                cctor = new MethodDefUser(".cctor",
                    MethodSig.CreateStatic(module.CorLibTypes.Void),
                    MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.HideBySig |
                    MethodAttributes.SpecialName | MethodAttributes.RTSpecialName);
                gt.Methods.Add(cctor);
                cctor.Body = new CilBody();
                cctor.Body.Instructions.Add(Instruction.Create(OpCodes.Call, boot));
                cctor.Body.Instructions.Add(Instruction.Create(OpCodes.Ret));
            }
            else
            {
                cctor.Body.Instructions.Insert(0, Instruction.Create(OpCodes.Call, boot));
            }
        }
    }
}
