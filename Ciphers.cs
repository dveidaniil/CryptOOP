using System;
using System.Text;
using System.Security.Cryptography;

namespace TextEncryption
{
    abstract class Cipher
    {
        public abstract string Encrypt(string text, string key);
        public abstract string Decrypt(string text, string key);
    }

    abstract class LetterCipher : Cipher
    {
        protected const string Ru = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя";
        protected const string En = "abcdefghijklmnopqrstuvwxyz";

        protected abstract int[] GetShifts(string key);

        public override string Encrypt(string text, string key)
        {
            return Transform(text, key, 1);
        }

        public override string Decrypt(string text, string key)
        {
            return Transform(text, key, -1);
        }

        private string Transform(string text, string key, int direction)
        {
            int[] shifts = GetShifts(key);
            char[] result = text.ToCharArray();
            int j = 0;

            for (int i = 0; i < text.Length; i++)
            {
                char letter = char.ToLowerInvariant(text[i]);

                // Определяем алфавит текущей буквы.
                string alphabet = Ru;
                if (Ru.IndexOf(letter) == -1)
                    alphabet = En;

                int index = alphabet.IndexOf(letter);
                if (index == -1)
                    continue;

                // Не меняем символы, которых нет в русском и английском алфавитах.
                if (text[i] != letter && text[i] != char.ToUpperInvariant(letter))
                    continue;

                int n = alphabet.Length;
                int shift = shifts[j] % n;
                int newIndex = (index + direction * shift + n) % n;

                char newLetter = alphabet[newIndex];
                if (char.IsUpper(text[i]))
                    newLetter = char.ToUpperInvariant(newLetter);

                result[i] = newLetter;

                // Пробелы и другие символы не расходуют буквы ключа.
                j++;
                if (j == shifts.Length)
                    j = 0;
            }

            return new string(result);
        }
    }

    class CaesarCipher : LetterCipher
    {
        protected override int[] GetShifts(string key)
        {
            int shift;
            if (!int.TryParse(key, out shift))
                throw new ArgumentException("Введите целое число для сдвига.");

            return new int[] { shift };
        }
    }

    class VigenereCipher : LetterCipher
    {
        protected override int[] GetShifts(string key)
        {
            if (string.IsNullOrWhiteSpace(key))
                throw new ArgumentException("Введите ключевое слово.");

            int[] shifts = new int[key.Length];

            for (int i = 0; i < key.Length; i++)
            {
                char letter = char.ToLowerInvariant(key[i]);
                int shift = Ru.IndexOf(letter);

                if (shift == -1)
                    shift = En.IndexOf(letter);

                if (shift == -1)
                    throw new ArgumentException("В ключе допустимы только русские и английские буквы.");

                shifts[i] = shift;
            }

            return shifts;
        }
    }

    class AesCipher : Cipher
    {
        const string Prefix = "TC1:";
        const int Iterations = 600000;

        private byte[] Part(byte[] data, int start, int count)
        {
            byte[] result = new byte[count];
            Array.Copy(data, start, result, 0, count);
            return result;
        }

        // Из пароля получаем 64 байта для двух ключей по 32 байта.
        private byte[] Keys(string password, byte[] salt)
        {
            if (string.IsNullOrWhiteSpace(password))
                throw new ArgumentException("Введите пароль.");

            using (Rfc2898DeriveBytes kdf = new Rfc2898DeriveBytes(password, salt, Iterations, HashAlgorithmName.SHA256))
            {
                return kdf.GetBytes(64);
            }
        }

        public override string Encrypt(string text, string key)
        {
            byte[] salt = new byte[16];
            using (RandomNumberGenerator random = RandomNumberGenerator.Create())
            {
                random.GetBytes(salt);
            }

            byte[] keys = Keys(key, salt);
            byte[] aesKey = Part(keys, 0, 32);
            byte[] hmacKey = Part(keys, 32, 32);

            byte[] original = Encoding.UTF8.GetBytes(text);
            byte[] encrypted;
            byte[] iv;

            // Шифруем текст с помощью стандартного класса Aes.
            using (Aes aes = Aes.Create())
            {
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = aesKey;
                aes.GenerateIV();
                iv = aes.IV;

                using (ICryptoTransform encryptor = aes.CreateEncryptor())
                {
                    encrypted = encryptor.TransformFinalBlock(original, 0, original.Length);
                }
            }

            // Формат записи: соль, IV, шифротекст, HMAC.
            int size = 32 + encrypted.Length;
            byte[] data = new byte[size + 32];

            Array.Copy(salt, 0, data, 0, 16);
            Array.Copy(iv, 0, data, 16, 16);
            Array.Copy(encrypted, 0, data, 32, encrypted.Length);

            // HMAC нужен, чтобы проверить пароль и целостность записи.
            using (HMACSHA256 mac = new HMACSHA256(hmacKey))
            {
                byte[] tag = mac.ComputeHash(data, 0, size);
                Array.Copy(tag, 0, data, size, 32);
            }

            return Prefix + Convert.ToBase64String(data);
        }

        public override string Decrypt(string text, string key)
        {
            text = text.Trim();
            if (!text.StartsWith(Prefix, StringComparison.Ordinal))
                throw new FormatException("Ожидается текст AES-256 с пометкой TC1:.");

            byte[] all = Convert.FromBase64String(text.Substring(Prefix.Length));
            if (all.Length < 80 || all.Length % 16 != 0)
                throw new FormatException("Неверная длина данных AES-256.");

            int size = all.Length - 32;
            byte[] salt = Part(all, 0, 16);
            byte[] iv = Part(all, 16, 16);
            byte[] encrypted = Part(all, 32, size - 32);
            byte[] savedTag = Part(all, size, 32);

            byte[] keys = Keys(key, salt);
            byte[] aesKey = Part(keys, 0, 32);
            byte[] hmacKey = Part(keys, 32, 32);

            using (HMACSHA256 mac = new HMACSHA256(hmacKey))
            {
                byte[] tag = mac.ComputeHash(all, 0, size);
                int diff = 0;

                // Сравниваем все байты, не прерывая цикл при первом отличии.
                for (int i = 0; i < tag.Length; i++)
                {
                    diff = diff | (tag[i] ^ savedTag[i]);
                }

                if (diff != 0)
                    throw new ArgumentException("Неверный пароль или данные изменены.");
            }

            using (Aes aes = Aes.Create())
            {
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = aesKey;
                aes.IV = iv;

                using (ICryptoTransform decryptor = aes.CreateDecryptor())
                {
                    byte[] original = decryptor.TransformFinalBlock(encrypted, 0, encrypted.Length);
                    return Encoding.UTF8.GetString(original);
                }
            }
        }
    }
}
