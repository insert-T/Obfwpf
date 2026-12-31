using System;
using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace ObfRuntime
{
    internal static class Guards
    {
        public const int FLAG_ANTI_DEBUG = 1;
        public const int FLAG_ANTI_VM = 2;
        public const int FLAG_ANTI_PATCH = 4;
        public const int REACTION_SHIFT = 8;
        public const int REACTION_MASK = 0xF;

        public static bool Corrupted;
        static bool debugChecked;

        public static int Reaction(int flags)
        {
            return (flags >> REACTION_SHIFT) & REACTION_MASK;
        }

        public static void Run(Assembly target, int flags)
        {
            int reaction = Reaction(flags);
            try
            {
                if ((flags & FLAG_ANTI_DEBUG) != 0 && IsDebugging())
                    React(reaction, "debugger");
                if ((flags & FLAG_ANTI_VM) != 0 && IsVirtualMachine())
                    React(reaction, "vm");
                if ((flags & FLAG_ANTI_PATCH) != 0 && !VerifyHash(target))
                    React(reaction, "patch");
            }
            catch (InvalidOperationException)
            {
                throw; // reaction == Throw must surface to the caller
            }
            catch (Exception)
            {
                // guard failure should never crash the host silently
            }
        }

        public static void CheckDebug()
        {
            if (debugChecked) return;
            debugChecked = true;
            if (IsDebugging())
                React(Reaction(Bootstrap.Flags), "debugger");
        }

        private static void React(int reaction, string what)
        {
            Corrupted = true;
            switch (reaction)
            {
                case 0:
                    Environment.FailFast("ObfRuntime: protection triggered (" + what + ").");
                    break;
                case 1:
                    try { Process.GetCurrentProcess().Kill(); }
                    catch { try { Environment.Exit(1); } catch { } }
                    break;
                case 2:
                    throw new InvalidOperationException("ObfRuntime: integrity check failed (" + what + ").");
                default:
                    break;
            }
        }

        public static bool IsDebugging()
        {
            try { if (Debugger.IsAttached) return true; } catch { }
            try { if (Native.IsDebuggerPresent()) return true; } catch { }
            try
            {
                bool dbg = false;
                Native.CheckRemoteDebuggerPresent(Native.GetCurrentProcess(), ref dbg);
                if (dbg) return true;
            }
            catch { }
            return false;
        }

        public static bool IsVirtualMachine()
        {
            try
            {
                foreach (Process p in Process.GetProcesses())
                {
                    string n = p.ProcessName.ToLowerInvariant();
                    if (n.Contains("vmtools") || n.Contains("vbox") || n.Contains("vmware") ||
                        n.Contains("xenservice") || n.Contains("qemu") || n.Contains("prl_") ||
                        n.Contains("virtualbox") || n.Contains("vmsrvc") || n.Contains("vmusrvc"))
                        return true;
                }
            }
            catch { }

            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    string d = nic.GetPhysicalAddress().ToString().ToLowerInvariant();
                    if (d.StartsWith("080027") || d.StartsWith("005056") || d.StartsWith("000c29") ||
                        d.StartsWith("00155d") || d.StartsWith("00163e") || d.StartsWith("000569") ||
                        d.StartsWith("0003ff"))
                        return true;
                }
            }
            catch { }

            try
            {
                string all = (ReadReg("SystemManufacturer") + " " + ReadReg("SystemProductName") + " " + ReadReg("BIOSVendor")).ToLowerInvariant();
                if (all.Contains("virtualbox") || all.Contains("vmware") || all.Contains("qemu") ||
                    all.Contains("xen") || all.Contains("hyper-v") || all.Contains("innotek") ||
                    all.Contains("parallels") || all.Contains("virtual"))
                    return true;
            }
            catch { }

            return false;
        }

        static string ReadReg(string value)
        {
            IntPtr hKey;
            int rc = Native.RegOpenKeyEx(new IntPtr(unchecked((int)0x80000002)), @"HARDWARE\DESCRIPTION\System\BIOS", 0, 0x20019, out hKey);
            if (rc != 0) return "";
            try
            {
                int type = 0;
                int size = 1024;
                StringBuilder sb = new StringBuilder(size);
                rc = Native.RegQueryValueEx(hKey, value, IntPtr.Zero, ref type, sb, ref size);
                return rc == 0 ? sb.ToString() : "";
            }
            finally
            {
                try { Native.RegCloseKey(hKey); } catch { }
            }
        }

        public static bool VerifyHash(Assembly target)
        {
            try
            {
                string path = target.Location;
                if (string.IsNullOrEmpty(path) || !File.Exists(path))
                    return true;

                byte[] guard = ReadGuardResource(target);
                if (guard == null || guard.Length < 48)
                    return true;

                byte[] marker = new byte[16];
                byte[] expected = new byte[32];
                Array.Copy(guard, 0, marker, 0, 16);
                Array.Copy(guard, 16, expected, 0, 32);

                byte[] file = File.ReadAllBytes(path);
                int idx = IndexOf(file, marker);
                if (idx < 0 || idx + 48 > file.Length)
                    return false;

                for (int i = 0; i < 32; i++)
                    file[idx + 16 + i] = 0;

                byte[] hash;
                using (SHA256 sha = SHA256.Create())
                    hash = sha.ComputeHash(file);

                for (int i = 0; i < 32; i++)
                    if (hash[i] != expected[i])
                        return false;
                return true;
            }
            catch
            {
                return true;
            }
        }

        static byte[] ReadGuardResource(Assembly target)
        {
            try
            {
                using (Stream s = target.GetManifestResourceStream("ObfPatch.guard"))
                {
                    if (s == null) return null;
                    using (MemoryStream ms = new MemoryStream())
                    {
                        s.CopyTo(ms);
                        return ms.ToArray();
                    }
                }
            }
            catch
            {
                return null;
            }
        }

        static int IndexOf(byte[] data, byte[] pattern)
        {
            int limit = data.Length - pattern.Length;
            for (int i = 0; i <= limit; i++)
            {
                bool ok = true;
                for (int j = 0; j < pattern.Length; j++)
                {
                    if (data[i + j] != pattern[j]) { ok = false; break; }
                }
                if (ok) return i;
            }
            return -1;
        }
    }
}
