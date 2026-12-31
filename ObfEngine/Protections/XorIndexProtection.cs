using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System.Collections.Generic;
using System.Linq;

namespace ObfEngine.Protections
{
    /// <summary>
    /// Obfuscates array indices: the index value on the stack is passed through
    /// (v ^ K) ^ K, which leaves the value unchanged but hides the real index.
    /// Applied to ldelem* / ldelema (where the index is on top of the stack).
    /// </summary>
    public class XorIndexProtection : ProtectionBase
    {
        public XorIndexProtection(Ctx ctx, ObfuscationReport report) : base(ctx, report) { }

        public override void Run()
        {
            foreach (var m in EnumerateMethods())
            {
                if (!Eligible(m)) continue;
                var ins = m.Body.Instructions;
                foreach (var instr in ins.ToArray())
                {
                    if (!IsElementLoad(instr.OpCode.Code)) continue;
                    int k = ctx.Rnd.Next(1, 0x7FFFFFFF);
                    var seq = new[]
                    {
                        Il.I(OpCodes.Ldc_I4, k),
                        Il.I(OpCodes.Xor),
                        Il.I(OpCodes.Ldc_I4, k),
                        Il.I(OpCodes.Xor),
                    };
                    m.Body.InsertBefore(instr, seq);
                    report.XoredIndices++;
                }
            }
        }

        private static bool IsElementLoad(Code c)
        {
            switch (c)
            {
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
                case Code.Ldelema:
                    return true;
                default:
                    return false;
            }
        }
    }
}
