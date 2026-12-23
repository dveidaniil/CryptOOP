using System;
using System.Security.Cryptography;

namespace TextEncryption
{
    static class PasswordGenerator
    {
        // Выбираем случайный индекс без смещения вероятностей.
        static int Pick(RandomNumberGenerator random, int count)
        {
            byte[] bytes = new byte[1];
            int limit = 256 - 256 % count;

            do
            {
                random.GetBytes(bytes);
            }
            while (bytes[0] >= limit);

            return bytes[0] % count;
        }

        public static string Generate(int length, bool[] selected)
        {
            string[] groups =
            {
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "abcdefghijklmnopqrstuvwxyz",
                "0123456789",
                "!@#$%&*?+-_="
            };

            if (length < 8 || length > 64)
                throw new ArgumentException("Длина пароля должна быть от 8 до 64.");

            string pool = "";
            for (int i = 0; i < groups.Length; i++)
            {
                if (selected[i])
                    pool += groups[i];
            }

            if (pool.Length == 0)
                throw new ArgumentException("Выберите хотя бы один набор символов.");

            char[] password = new char[length];
            int pos = 0;

            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                // В пароль должен попасть хотя бы один символ каждой выбранной группы.
                for (int i = 0; i < groups.Length; i++)
                {
                    if (selected[i])
                    {
                        string group = groups[i];
                        password[pos] = group[Pick(rng, group.Length)];
                        pos++;
                    }
                }

                // Заполняем свободные позиции.
                for (int i = pos; i < length; i++)
                {
                    password[i] = pool[Pick(rng, pool.Length)];
                }

                // Перемешиваем символы.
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
