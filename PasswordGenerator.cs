using System;
using System.Security.Cryptography;

namespace TextEncryption
{
    static class PasswordGenerator
    {
        static int Pick(RandomNumberGenerator random, int count)
        {
            byte[] b = new byte[1];
            int limit = 256 - 256 % count;
            do
            {
                random.GetBytes(b);
            }
            while (b[0] >= limit);
            return b[0] % count;
        }

        public static string Generate(int length, bool[] selected)
        {
            string[] groups = { "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz",
                                "0123456789", "!@#$%&*?+-_=" };
            if (length < 8 || length > 64)
                throw new ArgumentException("Длина пароля должна быть от 8 до 64.");
            string pool = "";
            char[] password = new char[length];
            int pos = 0;
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                for (int i = 0; i < groups.Length; i++)
                {
                    if (!selected[i]) continue;
                    string group = groups[i];
                    pool += group;
                    password[pos] = group[Pick(rng, group.Length)];
                    pos++;
                }
                if (pool.Length == 0)
                    throw new ArgumentException("Выберите хотя бы один набор символов.");
                while (pos < length)
                {
                    password[pos] = pool[Pick(rng, pool.Length)];
                    pos++;
                }

                for (int i = length - 1; i > 0; i--)
                {
                    int j = Pick(rng, i + 1);
                    char temp = password[i];
                    password[i] = password[j];
                    password[j] = temp;
                }
            }
            return new string(password);
        }
    }
}
