using System;
using System.Text;

namespace ObfRuntime
{
    /// <summary>
    /// Decrypts strings / native method names produced by the obfuscator.
    /// Format: base64( key[1] + xor(payload, key) )
    /// </summary>
    internal static class Str
    {
        public static string Dec(string s)
        {
            if (string.IsNullOrEmpty(s))
                return string.Empty;
            try
            {
                byte[] raw = Convert.FromBase64String(s);
                if (raw.Length == 0)
                    return string.Empty;
                byte key = raw[0];
                for (int i = 1; i < raw.Length; i++)
                    raw[i] ^= key;
                return Encoding.UTF8.GetString(raw, 1, raw.Length - 1);
            }
            catch
            {
                return string.Empty;
            }
        }

        public static string Enc(string s, int key)
        {
            if (string.IsNullOrEmpty(s))
                return Convert.ToBase64String(new byte[] { (byte)key });
            byte[] payload = Encoding.UTF8.GetBytes(s);
            byte[] raw = new byte[payload.Length + 1];
            raw[0] = (byte)key;
            for (int i = 0; i < payload.Length; i++)
                raw[i + 1] = (byte)(payload[i] ^ key);
            return Convert.ToBase64String(raw);
        }
    }
}
