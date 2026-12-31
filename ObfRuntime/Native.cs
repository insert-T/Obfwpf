using System;
using System.Runtime.InteropServices;
using System.Text;

namespace ObfRuntime
{
    internal static class Native
    {
        [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr LoadLibrary(string lpFileName);

        [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);

        [DllImport("kernel32", SetLastError = true)]
        public static extern bool IsDebuggerPresent();

        [DllImport("kernel32", SetLastError = true)]
        public static extern bool CheckRemoteDebuggerPresent(IntPtr hProcess, ref bool isDebuggerPresent);

        [DllImport("kernel32", SetLastError = true)]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern int RegOpenKeyEx(IntPtr hKey, string subKey, int options, int samDesired, out IntPtr phkResult);

        [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern int RegQueryValueEx(IntPtr hKey, string valueName, IntPtr reserved, ref int type, StringBuilder value, ref int cbData);

        [DllImport("advapi32", SetLastError = true)]
        public static extern int RegCloseKey(IntPtr hKey);

        public static Delegate CreateDelegate(IntPtr proc, Type delType)
        {
            return Marshal.GetDelegateForFunctionPointer(proc, delType);
        }
    }
}
