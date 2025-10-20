using System;
using System.IO;
using System.Collections.Generic;
using System.Linq;
using System.Web;
using System.Security.Cryptography;
using System.Text;

namespace SeccionV1.Controllers
{
    public class AESCryptography
    {
        // Encryption key (must be 16 bytes for AES-128 or 32 bytes para AES-256)
        private static readonly string encryptionKey = "YourKey123456789"; // 16 characters for AES-128

        // Encrypt method
        public string Encrypt(string plainText)
        {
            byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);  // Convert text in bytes
            byte[] keyBytes = Encoding.UTF8.GetBytes(encryptionKey);  // Convert key in bytes

            // Verificación del tamaño de la clave
            if (keyBytes.Length != 16 && keyBytes.Length != 32)
            {
                throw new ArgumentException("La clave debe tener 16 o 32 caracteres.");
            }

            using (Aes aes = Aes.Create())
            {
                aes.Key = keyBytes;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                // Generar IV aleatorio de 16 bytes
                aes.GenerateIV();
                byte[] iv = aes.IV;

                using (MemoryStream ms = new MemoryStream())
                {
                    using (CryptoStream cryptoStream = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                    {
                        cryptoStream.Write(plainBytes, 0, plainBytes.Length);
                        cryptoStream.FlushFinalBlock();

                        byte[] encryptedBytes = ms.ToArray();

                        // Combinar el IV con los datos encriptados y devolver como Base64
                        byte[] combinedBytes = new byte[iv.Length + encryptedBytes.Length];
                        Array.Copy(iv, 0, combinedBytes, 0, iv.Length);  // Colocar el IV al inicio
                        Array.Copy(encryptedBytes, 0, combinedBytes, iv.Length, encryptedBytes.Length);  // Luego, los datos encriptados

                        return Convert.ToBase64String(combinedBytes);  // Devuelve la cadena encriptada en Base64
                    }
                }
            }
        }

        // Método para desencriptar
        public string Decrypt(string encryptedText)
        {
            if (string.IsNullOrEmpty(encryptedText))
            {
                throw new ArgumentNullException("encryptedText", "The encrypted text cannot be null or empty.");
            }

            // Verificar si el texto está en Base64
            if (!IsBase64String(encryptedText))
            {
                throw new FormatException("The input is not a valid Base-64 string.");
            }

            byte[] combinedBytes = Convert.FromBase64String(encryptedText);  // Convertir la cadena Base64 en bytes
            byte[] keyBytes = Encoding.UTF8.GetBytes(encryptionKey);  // Convertir la clave en bytes

            // Verificación del tamaño de la clave
            if (keyBytes.Length != 16 && keyBytes.Length != 32)
            {
                throw new ArgumentException("La clave debe tener 16 o 32 caracteres.");
            }

            using (Aes aes = Aes.Create())
            {
                aes.Key = keyBytes;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                // Extraer el IV de los primeros 16 bytes
                byte[] iv = new byte[16];
                Array.Copy(combinedBytes, 0, iv, 0, iv.Length);  // Copiar el IV desde la cadena encriptada
                aes.IV = iv;

                // Extraer los datos encriptados (después del IV)
                byte[] encryptedBytes = new byte[combinedBytes.Length - iv.Length];
                Array.Copy(combinedBytes, iv.Length, encryptedBytes, 0, encryptedBytes.Length);  // Extraer los datos encriptados

                using (MemoryStream ms = new MemoryStream())
                {
                    using (CryptoStream cryptoStream = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Write))
                    {
                        cryptoStream.Write(encryptedBytes, 0, encryptedBytes.Length);  // Escribir los datos encriptados en el stream
                        cryptoStream.FlushFinalBlock();
                        return Encoding.UTF8.GetString(ms.ToArray());  // Devolver la cadena desencriptada
                    }
                }
            }
        }

        // Método auxiliar para verificar si una cadena es Base64 válida
        private bool IsBase64String(string s)
        {
            if (string.IsNullOrEmpty(s))
            {
                return false;
            }

            // Base64 String length should be divisible by 4
            if (s.Length % 4 != 0)
            {
                return false;
            }

            // Check for invalid Base64 characters
            try
            {
                Convert.FromBase64String(s);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}