using System;
using System.Reflection;
using System.Runtime.InteropServices;

namespace ObfRuntime
{
    /// <summary>
    /// Entry point of the embedded runtime. The target module's initializer calls
    /// Init() through reflection, so the target never needs a static reference to
    /// this assembly (which keeps assembly binding simple and safe).
    /// </summary>
    public static class Bootstrap
    {
        public static Assembly TargetAssembly;
        public static Module TargetModule;
        public static int Flags;

        public static void Init(Assembly target, Module module, int flags)
        {
            TargetAssembly = target;
            TargetModule = module;
            Flags = flags;
            Guards.Run(target, flags);
        }

        /// <summary>Runtime table for VM token resolution (indices assigned by the obfuscator).</summary>
        public static object[] VmTable = new object[0];

        public static void BindVm(int index, object value)
        {
            try
            {
                if (index < 0) return;
                if (index >= VmTable.Length)
                {
                    object[] t = new object[index + 1];
                    Array.Copy(VmTable, t, VmTable.Length);
                    VmTable = t;
                }
                VmTable[index] = value;
            }
            catch { }
        }

        /// <summary>Binds a managed method to a generated delegate type/field.</summary>
        public static void Bind(MethodBase method, Type delType, FieldInfo field)
        {
            if (method == null || delType == null || field == null) return;
            try
            {
                MethodInfo mi = method as MethodInfo;
                if (mi == null) return;
                Delegate d = mi.CreateDelegate(delType);
                if (d != null) field.SetValue(null, d);
            }
            catch { }
        }

        /// <summary>Binds a runtime method (by name) to a generated delegate type/field.</summary>
        public static void BindRuntime(string typeName, string methodName, Type delType, FieldInfo field)
        {
            try
            {
                Type t = Assembly.GetExecutingAssembly().GetType(typeName, false);
                if (t == null) return;
                MethodInfo mi = t.GetMethod(methodName, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static);
                if (mi == null) return;
                Delegate d = mi.CreateDelegate(delType);
                if (d != null) field.SetValue(null, d);
            }
            catch { }
        }

        /// <summary>Binds a native exports to a generated delegate type/field.</summary>
        public static void BindNative(int id, Type delType, FieldInfo field, string dllEnc, string entryEnc)
        {
            try
            {
                string dll = Str.Dec(dllEnc);
                string entry = Str.Dec(entryEnc);
                if (dll.Length == 0 || entry.Length == 0) return;
                IntPtr h = Native.LoadLibrary(dll);
                if (h == IntPtr.Zero) return;
                IntPtr proc = Native.GetProcAddress(h, entry);
                if (proc == IntPtr.Zero) return;
                Delegate d = Native.CreateDelegate(proc, delType);
                if (d != null) field.SetValue(null, d);
            }
            catch { }
        }

        /// <summary>Stores VM bytecode into a generated field.</summary>
        public static void SetCode(FieldInfo field, string base64)
        {
            try
            {
                if (field != null && !string.IsNullOrEmpty(base64))
                    field.SetValue(null, Convert.FromBase64String(base64));
            }
            catch { }
        }

        /// <summary>Runs VM bytecode. Bound to generated delegate fields by the obfuscator.</summary>
        public static object RunVmFast(byte[] raw, object[] args)
        {
            return Vm.Run(raw, args, new object[1024]);
        }

        public static object RunVm(byte[] raw, object[] args, object[] locals)
        {
            return Vm.Run(raw, args, locals);
        }

        /// <summary>Optional per-method anti-debug tick.</summary>
        public static void Tick()
        {
            Guards.CheckDebug();
        }
    }
}
