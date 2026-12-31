using System;
using System.Globalization;
using System.Reflection;
using System.Text;

namespace ObfRuntime
{
    /// <summary>
    /// Tiny stack virtual machine. Executes bytecode produced by the obfuscator.
    /// Values are boxed objects; arithmetic is dispatched on the runtime type.
    /// </summary>
    internal static class Vm
    {
        // opcodes
        const byte NOP = 0x01;
        const byte LDC_I4 = 0x02;
        const byte LDC_I8 = 0x03;
        const byte LDC_R4 = 0x04;
        const byte LDC_R8 = 0x05;
        const byte LDC_STR = 0x06;
        const byte LDC_NULL = 0x07;
        const byte LDARG = 0x08;
        const byte LDLOC = 0x09;
        const byte STARG = 0x0A;
        const byte STLOC = 0x0B;
        const byte DUP = 0x0C;
        const byte POP = 0x0D;
        const byte ADD = 0x10;
        const byte SUB = 0x11;
        const byte MUL = 0x12;
        const byte DIV = 0x13;
        const byte REM = 0x14;
        const byte AND = 0x15;
        const byte OR = 0x16;
        const byte XOR = 0x17;
        const byte SHL = 0x18;
        const byte SHR = 0x19;
        const byte NEG = 0x1A;
        const byte NOT = 0x1B;
        const byte CONV = 0x1C;
        const byte CEQ = 0x20;
        const byte CGT = 0x21;
        const byte CLT = 0x22;
        const byte CGT_UN = 0x23;
        const byte CLT_UN = 0x24;
        const byte BR = 0x30;
        const byte BRTRUE = 0x31;
        const byte BRFALSE = 0x32;
        const byte SWITCH = 0x33;
        const byte CALL = 0x40;
        const byte LDFLD = 0x41;
        const byte STFLD = 0x42;
        const byte LDSFLD = 0x43;
        const byte STSFLD = 0x44;
        const byte CASTCLASS = 0x45;
        const byte ISINST = 0x46;
        const byte BOX = 0x47;
        const byte UNBOX_ANY = 0x48;
        const byte NEWARR = 0x49;
        const byte LDLEN = 0x4A;
        const byte LDELEM = 0x4B;
        const byte STELEM = 0x4C;
        const byte RET = 0x50;

        const byte CALL_INSTANCE = 1;
        const byte CALL_NEWOBJ = 2;

        const int HEADER = 11;

        public static object Run(byte[] raw, object[] args, object[] locals)
        {
            if (raw == null || raw.Length < HEADER) return null;
            byte[] code = Decrypt(raw);
            Module mod = Bootstrap.TargetModule;
            object[] stack = new object[1024];
            int sp = 0;
            int pc = 0;
            int len = code.Length;

            while (pc < len)
            {
                byte op = code[pc++];
                switch (op)
                {
                    case NOP: break;
                    case LDC_I4: stack[sp++] = ReadI32(code, ref pc); break;
                    case LDC_I8: stack[sp++] = ReadI64(code, ref pc); break;
                    case LDC_R4: stack[sp++] = ReadR4(code, ref pc); break;
                    case LDC_R8: stack[sp++] = ReadR8(code, ref pc); break;
                    case LDC_STR:
                        {
                            int slen = ReadU16(code, ref pc);
                            stack[sp++] = slen == 0 ? string.Empty : Encoding.UTF8.GetString(code, pc, slen);
                            pc += slen;
                            break;
                        }
                    case LDC_NULL: stack[sp++] = null; break;
                    case LDARG: stack[sp++] = args == null ? null : args[ReadU16(code, ref pc)]; break;
                    case LDLOC: stack[sp++] = locals == null ? null : locals[ReadU16(code, ref pc)]; break;
                    case STARG: args[ReadU16(code, ref pc)] = stack[--sp]; break;
                    case STLOC: locals[ReadU16(code, ref pc)] = stack[--sp]; break;
                    case DUP: stack[sp] = stack[sp - 1]; sp++; break;
                    case POP: sp--; break;
                    case ADD: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = Add(a, b); break; }
                    case SUB: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = Sub(a, b); break; }
                    case MUL: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = Mul(a, b); break; }
                    case DIV: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = Div(a, b); break; }
                    case REM: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = Rem(a, b); break; }
                    case AND: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = And(a, b); break; }
                    case OR: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = Or(a, b); break; }
                    case XOR: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = Xor(a, b); break; }
                    case SHL: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = Shl(a, b); break; }
                    case SHR: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = Shr(a, b); break; }
                    case NEG: stack[sp - 1] = Neg(stack[sp - 1]); break;
                    case NOT: stack[sp - 1] = Not(stack[sp - 1]); break;
                    case CONV: stack[sp - 1] = Conv(stack[sp - 1], ReadU16(code, ref pc)); break;
                    case CEQ: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = Ceq(a, b); break; }
                    case CGT: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = Cgt(a, b); break; }
                    case CLT: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = Clt(a, b); break; }
                    case CGT_UN: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = CgtUn(a, b); break; }
                    case CLT_UN: { object b = stack[--sp], a = stack[--sp]; stack[sp++] = CltUn(a, b); break; }
                    case BR: { int brOff = ReadI32(code, ref pc); pc += brOff; break; }
                    case BRTRUE: { int off = ReadI32(code, ref pc); if (Truthy(stack[--sp])) pc += off; break; }
                    case BRFALSE: { int off = ReadI32(code, ref pc); if (!Truthy(stack[--sp])) pc += off; break; }
                    case SWITCH:
                        {
                            int n = ReadU16(code, ref pc);
                            int[] offs = new int[n];
                            for (int i = 0; i < n; i++) offs[i] = ReadI32(code, ref pc);
                            int idx = Convert.ToInt32(stack[--sp], CultureInfo.InvariantCulture);
                            pc += (idx >= 0 && idx < n) ? offs[idx] : 0;
                            break;
                        }
                    case CALL:
                        {
                            int token = ReadI32(code, ref pc);
                            int argc = ReadU16(code, ref pc);
                            int flags = code[pc++];
                            object[] argv = new object[argc];
                            for (int i = argc - 1; i >= 0; i--) argv[i] = stack[--sp];
                            bool isNewObj = (flags & CALL_NEWOBJ) != 0;
                            bool isInstance = (flags & CALL_INSTANCE) != 0;
                            object target = isInstance ? argv[0] : null;
                            int start = isInstance ? 1 : 0;
                            object[] realArgs = argv;
                            if (isInstance && argc > 0)
                            {
                                realArgs = new object[argc - 1];
                                Array.Copy(argv, 1, realArgs, 0, argc - 1);
                            }
                            MethodBase mb = ResolveVmMethod(mod, token);
                            if (mb == null) throw new InvalidOperationException("vm: unresolved method 0x" + token.ToString("X8"));
                            object result;
                            if (isNewObj) result = ((ConstructorInfo)mb).Invoke(realArgs);
                            else result = ((MethodInfo)mb).Invoke(target, realArgs);
                            stack[sp++] = result;
                            break;
                        }
                    case LDFLD:
                        {
                            int token = ReadI32(code, ref pc);
                            object target = stack[--sp];
                            FieldInfo f = ResolveVmField(mod, token);
                            if (f == null) throw new InvalidOperationException("vm: unresolved field 0x" + token.ToString("X8"));
                            stack[sp++] = f.GetValue(target);
                            break;
                        }
                    case STFLD:
                        {
                            int token = ReadI32(code, ref pc);
                            object value = stack[--sp];
                            object target = stack[--sp];
                            FieldInfo f = ResolveVmField(mod, token);
                            if (f == null) throw new InvalidOperationException("vm: unresolved field 0x" + token.ToString("X8"));
                            f.SetValue(target, value);
                            break;
                        }
                    case LDSFLD:
                        {
                            int token = ReadI32(code, ref pc);
                            FieldInfo f = ResolveVmField(mod, token);
                            if (f == null) throw new InvalidOperationException("vm: unresolved field 0x" + token.ToString("X8"));
                            stack[sp++] = f.GetValue(null);
                            break;
                        }
                    case STSFLD:
                        {
                            int token = ReadI32(code, ref pc);
                            object value = stack[--sp];
                            FieldInfo f = ResolveVmField(mod, token);
                            if (f == null) throw new InvalidOperationException("vm: unresolved field 0x" + token.ToString("X8"));
                            f.SetValue(null, value);
                            break;
                        }
                    case CASTCLASS:
                        {
                            Type t = ResolveType(mod, ReadI32(code, ref pc));
                            object v = stack[--sp];
                            if (v != null && t != null && !t.IsInstanceOfType(v)) throw new InvalidCastException("vm: castclass");
                            stack[sp++] = v;
                            break;
                        }
                    case ISINST:
                        {
                            Type t = ResolveType(mod, ReadI32(code, ref pc));
                            object v = stack[--sp];
                            stack[sp++] = (v != null && t != null && t.IsInstanceOfType(v)) ? v : null;
                            break;
                        }
                    case BOX:
                        {
                            ResolveType(mod, ReadI32(code, ref pc));
                            // value is already boxed in the VM object model
                            break;
                        }
                    case UNBOX_ANY:
                        {
                            Type t = ResolveType(mod, ReadI32(code, ref pc));
                            object v = stack[--sp];
                            if (v == null && t != null && t.IsValueType) throw new NullReferenceException("vm: unbox.any");
                            if (v != null && t != null && !t.IsInstanceOfType(v)) throw new InvalidCastException("vm: unbox.any");
                            stack[sp++] = v;
                            break;
                        }
                    case NEWARR:
                        {
                            Type t = ResolveType(mod, ReadI32(code, ref pc));
                            int n = Convert.ToInt32(stack[--sp], CultureInfo.InvariantCulture);
                            Type elem = t == null ? typeof(object) : t.GetElementType() ?? typeof(object);
                            stack[sp++] = Array.CreateInstance(elem, n);
                            break;
                        }
                    case LDLEN:
                        {
                            Array a = stack[--sp] as Array;
                            stack[sp++] = a == null ? 0 : a.Length;
                            break;
                        }
                    case LDELEM:
                        {
                            int idx = Convert.ToInt32(stack[--sp], CultureInfo.InvariantCulture);
                            Array a = stack[--sp] as Array;
                            stack[sp++] = a == null ? null : a.GetValue(idx);
                            break;
                        }
                    case STELEM:
                        {
                            object val = stack[--sp];
                            int idx = Convert.ToInt32(stack[--sp], CultureInfo.InvariantCulture);
                            Array a = stack[--sp] as Array;
                            if (a != null) a.SetValue(val, idx);
                            break;
                        }
                    case RET:
                        return sp > 0 ? stack[--sp] : null;
                    default:
                        throw new InvalidOperationException("vm: illegal opcode 0x" + op.ToString("X2"));
                }
            }
            return sp > 0 ? stack[--sp] : null;
        }

        static MethodBase ResolveVmMethod(Module mod, int token)
        {
            try
            {
                if (token >= 0 && token < Bootstrap.VmTable.Length && Bootstrap.VmTable[token] is MethodBase)
                    return (MethodBase)Bootstrap.VmTable[token];
            }
            catch { }
            if (mod == null) return null;
            try { return mod.ResolveMethod(token); } catch { return null; }
        }

        static FieldInfo ResolveVmField(Module mod, int token)
        {
            try
            {
                if (token >= 0 && token < Bootstrap.VmTable.Length && Bootstrap.VmTable[token] is FieldInfo)
                    return (FieldInfo)Bootstrap.VmTable[token];
            }
            catch { }
            if (mod == null) return null;
            try { return mod.ResolveField(token); } catch { return null; }
        }

        static Type ResolveType(Module mod, int token)
        {
            try
            {
                if (token >= 0 && token < Bootstrap.VmTable.Length && Bootstrap.VmTable[token] is Type)
                    return (Type)Bootstrap.VmTable[token];
            }
            catch { }
            if (mod == null) return null;
            try { return mod.ResolveType(token); } catch { return null; }
        }

        static byte[] Decrypt(byte[] raw)
        {
            byte[] code = new byte[raw.Length - HEADER];
            byte[] key = new byte[8];
            Buffer.BlockCopy(raw, 3, key, 0, 8);
            for (int i = 0; i < code.Length; i++)
                code[i] = (byte)(raw[HEADER + i] ^ key[i & 7] ^ (byte)(i * 13));
            return code;
        }

        static int ReadI32(byte[] c, ref int pc) { int v = BitConverter.ToInt32(c, pc); pc += 4; return v; }
        static long ReadI64(byte[] c, ref int pc) { long v = BitConverter.ToInt64(c, pc); pc += 8; return v; }
        static float ReadR4(byte[] c, ref int pc) { float v = BitConverter.ToSingle(c, pc); pc += 4; return v; }
        static double ReadR8(byte[] c, ref int pc) { double v = BitConverter.ToDouble(c, pc); pc += 8; return v; }
        static ushort ReadU16(byte[] c, ref int pc) { ushort v = BitConverter.ToUInt16(c, pc); pc += 2; return v; }

        static bool Truthy(object v)
        {
            if (v == null) return false;
            if (v is bool b) return b;
            if (v is int i) return i != 0;
            if (v is long l) return l != 0;
            if (v is byte by) return by != 0;
            if (v is sbyte sb) return sb != 0;
            if (v is short s) return s != 0;
            if (v is ushort us) return us != 0;
            if (v is uint ui) return ui != 0;
            if (v is ulong ul) return ul != 0;
            if (v is float f) return f != 0f;
            if (v is double d) return d != 0d;
            return true;
        }

        static int ToI32(object v) { return Convert.ToInt32(v, CultureInfo.InvariantCulture); }
        static long ToI64(object v) { return Convert.ToInt64(v, CultureInfo.InvariantCulture); }
        static double ToDbl(object v) { return Convert.ToDouble(v, CultureInfo.InvariantCulture); }

        static object Add(object a, object b)
        {
            if (a is int) { int x = (int)a, y = ToI32(b); return x + y; }
            if (a is long) { long x = (long)a, y = ToI64(b); return x + y; }
            if (a is short) { short x = (short)a; return (short)(x + Convert.ToInt16(b, CultureInfo.InvariantCulture)); }
            if (a is byte) { byte x = (byte)a; return (byte)(x + Convert.ToByte(b, CultureInfo.InvariantCulture)); }
            if (a is sbyte) { sbyte x = (sbyte)a; return (sbyte)(x + Convert.ToSByte(b, CultureInfo.InvariantCulture)); }
            if (a is ushort) { ushort x = (ushort)a; return (ushort)(x + Convert.ToUInt16(b, CultureInfo.InvariantCulture)); }
            if (a is uint) { uint x = (uint)a; return x + Convert.ToUInt32(b, CultureInfo.InvariantCulture); }
            if (a is ulong) { ulong x = (ulong)a; return x + Convert.ToUInt64(b, CultureInfo.InvariantCulture); }
            if (a is float) { float x = (float)a; return x + Convert.ToSingle(b, CultureInfo.InvariantCulture); }
            if (a is double) { double x = (double)a; return x + ToDbl(b); }
            if (a is decimal) { decimal x = (decimal)a; return x + Convert.ToDecimal(b, CultureInfo.InvariantCulture); }
            if (a is string) { string x = (string)a; return x + Convert.ToString(b, CultureInfo.InvariantCulture); }
            throw new InvalidOperationException("vm:add");
        }

        static object Sub(object a, object b)
        {
            if (a is int) { int x = (int)a, y = ToI32(b); return x - y; }
            if (a is long) { long x = (long)a, y = ToI64(b); return x - y; }
            if (a is short) { short x = (short)a; return (short)(x - Convert.ToInt16(b, CultureInfo.InvariantCulture)); }
            if (a is byte) { byte x = (byte)a; return (byte)(x - Convert.ToByte(b, CultureInfo.InvariantCulture)); }
            if (a is sbyte) { sbyte x = (sbyte)a; return (sbyte)(x - Convert.ToSByte(b, CultureInfo.InvariantCulture)); }
            if (a is ushort) { ushort x = (ushort)a; return (ushort)(x - Convert.ToUInt16(b, CultureInfo.InvariantCulture)); }
            if (a is uint) { uint x = (uint)a; return x - Convert.ToUInt32(b, CultureInfo.InvariantCulture); }
            if (a is ulong) { ulong x = (ulong)a; return x - Convert.ToUInt64(b, CultureInfo.InvariantCulture); }
            if (a is float) { float x = (float)a; return x - Convert.ToSingle(b, CultureInfo.InvariantCulture); }
            if (a is double) { double x = (double)a; return x - ToDbl(b); }
            if (a is decimal) { decimal x = (decimal)a; return x - Convert.ToDecimal(b, CultureInfo.InvariantCulture); }
            throw new InvalidOperationException("vm:sub");
        }

        static object Mul(object a, object b)
        {
            if (a is int) { int x = (int)a, y = ToI32(b); return x * y; }
            if (a is long) { long x = (long)a, y = ToI64(b); return x * y; }
            if (a is short) { short x = (short)a; return (short)(x * Convert.ToInt16(b, CultureInfo.InvariantCulture)); }
            if (a is byte) { byte x = (byte)a; return (byte)(x * Convert.ToByte(b, CultureInfo.InvariantCulture)); }
            if (a is sbyte) { sbyte x = (sbyte)a; return (sbyte)(x * Convert.ToSByte(b, CultureInfo.InvariantCulture)); }
            if (a is ushort) { ushort x = (ushort)a; return (ushort)(x * Convert.ToUInt16(b, CultureInfo.InvariantCulture)); }
            if (a is uint) { uint x = (uint)a; return x * Convert.ToUInt32(b, CultureInfo.InvariantCulture); }
            if (a is ulong) { ulong x = (ulong)a; return x * Convert.ToUInt64(b, CultureInfo.InvariantCulture); }
            if (a is float) { float x = (float)a; return x * Convert.ToSingle(b, CultureInfo.InvariantCulture); }
            if (a is double) { double x = (double)a; return x * ToDbl(b); }
            if (a is decimal) { decimal x = (decimal)a; return x * Convert.ToDecimal(b, CultureInfo.InvariantCulture); }
            throw new InvalidOperationException("vm:mul");
        }

        static object Div(object a, object b)
        {
            if (a is int) { int x = (int)a, y = ToI32(b); if (y == 0) throw new DivideByZeroException(); return x / y; }
            if (a is long) { long x = (long)a, y = ToI64(b); if (y == 0) throw new DivideByZeroException(); return x / y; }
            if (a is short) { short x = (short)a; short y = Convert.ToInt16(b, CultureInfo.InvariantCulture); if (y == 0) throw new DivideByZeroException(); return (short)(x / y); }
            if (a is byte) { byte x = (byte)a; byte y = Convert.ToByte(b, CultureInfo.InvariantCulture); if (y == 0) throw new DivideByZeroException(); return (byte)(x / y); }
            if (a is sbyte) { sbyte x = (sbyte)a; sbyte y = Convert.ToSByte(b, CultureInfo.InvariantCulture); if (y == 0) throw new DivideByZeroException(); return (sbyte)(x / y); }
            if (a is ushort) { ushort x = (ushort)a; ushort y = Convert.ToUInt16(b, CultureInfo.InvariantCulture); if (y == 0) throw new DivideByZeroException(); return (ushort)(x / y); }
            if (a is uint) { uint x = (uint)a; uint y = Convert.ToUInt32(b, CultureInfo.InvariantCulture); if (y == 0) throw new DivideByZeroException(); return x / y; }
            if (a is ulong) { ulong x = (ulong)a; ulong y = Convert.ToUInt64(b, CultureInfo.InvariantCulture); if (y == 0) throw new DivideByZeroException(); return x / y; }
            if (a is float) { float x = (float)a; return x / Convert.ToSingle(b, CultureInfo.InvariantCulture); }
            if (a is double) { double x = (double)a; return x / ToDbl(b); }
            if (a is decimal) { decimal x = (decimal)a; return x / Convert.ToDecimal(b, CultureInfo.InvariantCulture); }
            throw new InvalidOperationException("vm:div");
        }

        static object Rem(object a, object b)
        {
            if (a is int) { int x = (int)a, y = ToI32(b); if (y == 0) throw new DivideByZeroException(); return x % y; }
            if (a is long) { long x = (long)a, y = ToI64(b); if (y == 0) throw new DivideByZeroException(); return x % y; }
            if (a is short) { short x = (short)a; short y = Convert.ToInt16(b, CultureInfo.InvariantCulture); if (y == 0) throw new DivideByZeroException(); return (short)(x % y); }
            if (a is byte) { byte x = (byte)a; byte y = Convert.ToByte(b, CultureInfo.InvariantCulture); if (y == 0) throw new DivideByZeroException(); return (byte)(x % y); }
            if (a is sbyte) { sbyte x = (sbyte)a; sbyte y = Convert.ToSByte(b, CultureInfo.InvariantCulture); if (y == 0) throw new DivideByZeroException(); return (sbyte)(x % y); }
            if (a is ushort) { ushort x = (ushort)a; ushort y = Convert.ToUInt16(b, CultureInfo.InvariantCulture); if (y == 0) throw new DivideByZeroException(); return (ushort)(x % y); }
            if (a is uint) { uint x = (uint)a; uint y = Convert.ToUInt32(b, CultureInfo.InvariantCulture); if (y == 0) throw new DivideByZeroException(); return x % y; }
            if (a is ulong) { ulong x = (ulong)a; ulong y = Convert.ToUInt64(b, CultureInfo.InvariantCulture); if (y == 0) throw new DivideByZeroException(); return x % y; }
            if (a is float) { float x = (float)a; return x % Convert.ToSingle(b, CultureInfo.InvariantCulture); }
            if (a is double) { double x = (double)a; return x % ToDbl(b); }
            if (a is decimal) { decimal x = (decimal)a; return x % Convert.ToDecimal(b, CultureInfo.InvariantCulture); }
            throw new InvalidOperationException("vm:rem");
        }

        static object And(object a, object b)
        {
            if (a is int) { int x = (int)a; return x & ToI32(b); }
            if (a is long) { long x = (long)a; return x & ToI64(b); }
            if (a is bool) { bool x = (bool)a; return x & Convert.ToBoolean(b, CultureInfo.InvariantCulture); }
            if (a is byte) { byte x = (byte)a; return x & Convert.ToByte(b, CultureInfo.InvariantCulture); }
            if (a is sbyte) { sbyte x = (sbyte)a; return x & Convert.ToSByte(b, CultureInfo.InvariantCulture); }
            if (a is short) { short x = (short)a; return x & Convert.ToInt16(b, CultureInfo.InvariantCulture); }
            if (a is ushort) { ushort x = (ushort)a; return x & Convert.ToUInt16(b, CultureInfo.InvariantCulture); }
            if (a is uint) { uint x = (uint)a; return x & Convert.ToUInt32(b, CultureInfo.InvariantCulture); }
            if (a is ulong) { ulong x = (ulong)a; return x & Convert.ToUInt64(b, CultureInfo.InvariantCulture); }
            throw new InvalidOperationException("vm:and");
        }

        static object Or(object a, object b)
        {
            if (a is int) { int x = (int)a; return x | ToI32(b); }
            if (a is long) { long x = (long)a; return x | ToI64(b); }
            if (a is bool) { bool x = (bool)a; return x | Convert.ToBoolean(b, CultureInfo.InvariantCulture); }
            if (a is byte) { byte x = (byte)a; return x | Convert.ToByte(b, CultureInfo.InvariantCulture); }
            if (a is sbyte) { sbyte x = (sbyte)a; return x | Convert.ToSByte(b, CultureInfo.InvariantCulture); }
            if (a is short) { short x = (short)a; return x | Convert.ToInt16(b, CultureInfo.InvariantCulture); }
            if (a is ushort) { ushort x = (ushort)a; return x | Convert.ToUInt16(b, CultureInfo.InvariantCulture); }
            if (a is uint) { uint x = (uint)a; return x | Convert.ToUInt32(b, CultureInfo.InvariantCulture); }
            if (a is ulong) { ulong x = (ulong)a; return x | Convert.ToUInt64(b, CultureInfo.InvariantCulture); }
            throw new InvalidOperationException("vm:or");
        }

        static object Xor(object a, object b)
        {
            if (a is int) { int x = (int)a; return x ^ ToI32(b); }
            if (a is long) { long x = (long)a; return x ^ ToI64(b); }
            if (a is bool) { bool x = (bool)a; return x ^ Convert.ToBoolean(b, CultureInfo.InvariantCulture); }
            if (a is byte) { byte x = (byte)a; return x ^ Convert.ToByte(b, CultureInfo.InvariantCulture); }
            if (a is sbyte) { sbyte x = (sbyte)a; return x ^ Convert.ToSByte(b, CultureInfo.InvariantCulture); }
            if (a is short) { short x = (short)a; return x ^ Convert.ToInt16(b, CultureInfo.InvariantCulture); }
            if (a is ushort) { ushort x = (ushort)a; return x ^ Convert.ToUInt16(b, CultureInfo.InvariantCulture); }
            if (a is uint) { uint x = (uint)a; return x ^ Convert.ToUInt32(b, CultureInfo.InvariantCulture); }
            if (a is ulong) { ulong x = (ulong)a; return x ^ Convert.ToUInt64(b, CultureInfo.InvariantCulture); }
            throw new InvalidOperationException("vm:xor");
        }

        static object Shl(object a, object b)
        {
            int s = ToI32(b) & 0x3F;
            if (a is int) { int x = (int)a; return x << s; }
            if (a is long) { long x = (long)a; return x << s; }
            if (a is byte) { byte x = (byte)a; return (byte)(x << s); }
            if (a is sbyte) { sbyte x = (sbyte)a; return x << s; }
            if (a is short) { short x = (short)a; return (short)(x << s); }
            if (a is ushort) { ushort x = (ushort)a; return (ushort)(x << s); }
            if (a is uint) { uint x = (uint)a; return x << s; }
            if (a is ulong) { ulong x = (ulong)a; return x << s; }
            throw new InvalidOperationException("vm:shl");
        }

        static object Shr(object a, object b)
        {
            int s = ToI32(b) & 0x3F;
            if (a is int) { int x = (int)a; return x >> s; }
            if (a is long) { long x = (long)a; return x >> s; }
            if (a is byte) { byte x = (byte)a; return (byte)(x >> s); }
            if (a is sbyte) { sbyte x = (sbyte)a; return x >> s; }
            if (a is short) { short x = (short)a; return (short)(x >> s); }
            if (a is ushort) { ushort x = (ushort)a; return (ushort)(x >> s); }
            if (a is uint) { uint x = (uint)a; return x >> s; }
            if (a is ulong) { ulong x = (ulong)a; return x >> s; }
            throw new InvalidOperationException("vm:shr");
        }

        static object Neg(object a)
        {
            if (a is int) { int x = (int)a; return -x; }
            if (a is long) { long x = (long)a; return -x; }
            if (a is float) { float x = (float)a; return -x; }
            if (a is double) { double x = (double)a; return -x; }
            if (a is decimal) { decimal x = (decimal)a; return -x; }
            if (a is short) { short x = (short)a; return (short)-x; }
            if (a is sbyte) { sbyte x = (sbyte)a; return (sbyte)-x; }
            throw new InvalidOperationException("vm:neg");
        }

        static object Not(object a)
        {
            if (a is int) { int x = (int)a; return ~x; }
            if (a is long) { long x = (long)a; return ~x; }
            if (a is bool) { bool x = (bool)a; return !x; }
            if (a is byte) { byte x = (byte)a; return (byte)~x; }
            if (a is sbyte) { sbyte x = (sbyte)a; return (sbyte)~x; }
            if (a is short) { short x = (short)a; return (short)~x; }
            if (a is ushort) { ushort x = (ushort)a; return (ushort)~x; }
            if (a is uint) { uint x = (uint)a; return ~x; }
            if (a is ulong) { ulong x = (ulong)a; return ~x; }
            throw new InvalidOperationException("vm:not");
        }

        static object Conv(object v, int tc)
        {
            if (tc >= 0 && tc <= 7 && (v is float || v is double))
            {
                double d = ToDbl(v);
                switch (tc)
                {
                    case 0: return (sbyte)d;
                    case 1: return (byte)d;
                    case 2: return (short)d;
                    case 3: return (ushort)d;
                    case 4: return (int)d;
                    case 5: return (uint)d;
                    case 6: return (long)d;
                    case 7: return (ulong)d;
                }
            }
            switch (tc)
            {
                case 0: return Convert.ToSByte(v, CultureInfo.InvariantCulture);
                case 1: return Convert.ToByte(v, CultureInfo.InvariantCulture);
                case 2: return Convert.ToInt16(v, CultureInfo.InvariantCulture);
                case 3: return Convert.ToUInt16(v, CultureInfo.InvariantCulture);
                case 4: return Convert.ToInt32(v, CultureInfo.InvariantCulture);
                case 5: return Convert.ToUInt32(v, CultureInfo.InvariantCulture);
                case 6: return Convert.ToInt64(v, CultureInfo.InvariantCulture);
                case 7: return Convert.ToUInt64(v, CultureInfo.InvariantCulture);
                case 8: return Convert.ToSingle(v, CultureInfo.InvariantCulture);
                case 9: return Convert.ToDouble(v, CultureInfo.InvariantCulture);
                default: return Convert.ToInt32(v, CultureInfo.InvariantCulture);
            }
        }

        static int Cmp(object a, object b, bool unsigned)
        {
            if (a is float || a is double || b is float || b is double)
                return Convert.ToDouble(a, CultureInfo.InvariantCulture)
                    .CompareTo(Convert.ToDouble(b, CultureInfo.InvariantCulture));
            if (unsigned)
                return Convert.ToUInt64(a, CultureInfo.InvariantCulture)
                    .CompareTo(Convert.ToUInt64(b, CultureInfo.InvariantCulture));
            return Convert.ToInt64(a, CultureInfo.InvariantCulture)
                .CompareTo(Convert.ToInt64(b, CultureInfo.InvariantCulture));
        }

        static bool Ceq(object a, object b)
        {
            if (a == null || b == null) return a == null && b == null;
            if (a is string && b is string) return string.Equals((string)a, (string)b, StringComparison.Ordinal);
            if (a.GetType().IsValueType && b.GetType().IsValueType)
                return Cmp(a, b, false) == 0;
            return ReferenceEquals(a, b);
        }

        static bool IsNan(object v)
        {
            if (v is double) return double.IsNaN((double)v);
            if (v is float) return float.IsNaN((float)v);
            return false;
        }

        static bool Cgt(object a, object b) { if (IsNan(a) || IsNan(b)) return false; return Cmp(a, b, false) > 0; }
        static bool Clt(object a, object b) { if (IsNan(a) || IsNan(b)) return false; return Cmp(a, b, false) < 0; }
        static bool CgtUn(object a, object b) { if (IsNan(a) || IsNan(b)) return true; return Cmp(a, b, true) > 0; }
        static bool CltUn(object a, object b) { if (IsNan(a) || IsNan(b)) return true; return Cmp(a, b, true) < 0; }
    }
}
