using System;
using System.Text;

namespace ObfEngine
{
    /// <summary>
    /// Engine-side mirror of ObfRuntime.Str: base64(key[1] + xor(payload, key)).
    /// </summary>
    public static class StrEnc
    {
        public static string Enc(string s, byte key)
        {
            if (string.IsNullOrEmpty(s))
                return Convert.ToBase64String(new byte[] { key });
            byte[] payload = Encoding.UTF8.GetBytes(s);
            byte[] raw = new byte[payload.Length + 1];
            raw[0] = key;
            for (int i = 0; i < payload.Length; i++)
                raw[i + 1] = (byte)(payload[i] ^ key);
            return Convert.ToBase64String(raw);
        }

        public static string Enc(string s, Random rnd)
        {
            byte key = (byte)rnd.Next(1, 256);
            return Enc(s, key);
        }
    }
}
