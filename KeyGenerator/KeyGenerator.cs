public static class KeyGenerator
{
    private static string KeyDirectoryPath { get; } = @"C:\windows\minifilter_secure_folder";
    private static string KernelSignPublicKeyFilePath { get; } = Path.Combine(KeyDirectoryPath, "kernel_sign_pub_key.txt");
    private static string KernelSignSecretKeyFilePath { get; } = Path.Combine(KeyDirectoryPath, "kernel_sign_pri_key.txt");
    private static string KernelEncryptionPublicKeyFilePath { get; } = Path.Combine(KeyDirectoryPath, "kernel_encrypt_pub_key.txt");
    private static string KernelEncryptionSecretKeyFilePath { get; } = Path.Combine(KeyDirectoryPath, "kernel_encrypt_pri_key.txt");
    private static string UserSignPublicKeyFilePath { get; } = Path.Combine(KeyDirectoryPath, "user_sign_pub_key.txt");
    private static string UserSignSecretKeyFilePath { get; } = Path.Combine(KeyDirectoryPath, "user_sign_pri_key.txt");
    private static string UserEncryptionPublicKeyFilePath { get; } = Path.Combine(KeyDirectoryPath, "user_encrypt_pub_key.txt");
    private static string UserEncryptionSecretKeyFilePath { get; } = Path.Combine(KeyDirectoryPath, "user_encrypt_pri_key.txt");

    public static bool GenerateAllKeys()
    {
        try
        {
            Directory.CreateDirectory(KeyDirectoryPath);

            if (!GenerateAndSaveSigningKeyPair(
                    UserSignPublicKeyFilePath,
                    UserSignSecretKeyFilePath))
            {
                Console.Error.WriteLine("GenerateAllKeys: failed to generate user signing key pair.");
                return false;
            }

            if (!GenerateAndSaveEncryptionKeyPair(
                    UserEncryptionPublicKeyFilePath,
                    UserEncryptionSecretKeyFilePath))
            {
                Console.Error.WriteLine("GenerateAllKeys: failed to generate user encryption key pair.");
                return false;
            }

            if (!GenerateAndSaveSigningKeyPair(
                    KernelSignPublicKeyFilePath,
                    KernelSignSecretKeyFilePath))
            {
                Console.Error.WriteLine("GenerateAllKeys: failed to generate kernel signing key pair.");
                return false;
            }

            if (!GenerateAndSaveEncryptionKeyPair(
                    KernelEncryptionPublicKeyFilePath,
                    KernelEncryptionSecretKeyFilePath))
            {
                Console.Error.WriteLine("GenerateAllKeys: failed to generate kernel encryption key pair.");
                return false;
            }

            return true;
        }
        catch (Exception exceptionObject)
        {
            Console.Error.WriteLine(
                $"GenerateAllKeys: unexpected error: {exceptionObject.Message}");

            return false;
        }
    }

    private static bool GenerateAndSaveSigningKeyPair(
        string publicKeyFilePath,
        string secretKeyFilePath)
    {
        byte[] publicKeyBuffer =
            new byte[NaclNativeMethods.crypto_sign_PUBLICKEYBYTES];

        byte[] secretKeyBuffer =
            new byte[NaclNativeMethods.crypto_sign_SECRETKEYBYTES];

        if (!GenerateSigningKeyPair(publicKeyBuffer, secretKeyBuffer))
        {
            Console.Error.WriteLine(
                $"GenerateAndSaveSigningKeyPair: failed to generate signing keys for '{publicKeyFilePath}' and '{secretKeyFilePath}'.");

            return false;
        }

        if (!SaveKeyToFile(publicKeyFilePath, publicKeyBuffer))
        {
            Console.Error.WriteLine(
                $"GenerateAndSaveSigningKeyPair: failed to save signing public key to '{publicKeyFilePath}'.");

            return false;
        }

        if (!SaveKeyToFile(secretKeyFilePath, secretKeyBuffer))
        {
            Console.Error.WriteLine(
                $"GenerateAndSaveSigningKeyPair: failed to save signing secret key to '{secretKeyFilePath}'.");

            return false;
        }

        return true;
    }

    private static bool GenerateAndSaveEncryptionKeyPair(
        string publicKeyFilePath,
        string secretKeyFilePath)
    {
        byte[] publicKeyBuffer =
            new byte[NaclNativeMethods.crypto_box_PUBLICKEYBYTES];

        byte[] secretKeyBuffer =
            new byte[NaclNativeMethods.crypto_box_SECRETKEYBYTES];

        if (!GenerateEncryptionKeyPair(publicKeyBuffer, secretKeyBuffer))
        {
            Console.Error.WriteLine(
                $"GenerateAndSaveEncryptionKeyPair: failed to generate encryption keys for '{publicKeyFilePath}' and '{secretKeyFilePath}'.");

            return false;
        }

        if (!SaveKeyToFile(publicKeyFilePath, publicKeyBuffer))
        {
            Console.Error.WriteLine(
                $"GenerateAndSaveEncryptionKeyPair: failed to save encryption public key to '{publicKeyFilePath}'.");

            return false;
        }

        if (!SaveKeyToFile(secretKeyFilePath, secretKeyBuffer))
        {
            Console.Error.WriteLine(
                $"GenerateAndSaveEncryptionKeyPair: failed to save encryption secret key to '{secretKeyFilePath}'.");

            return false;
        }

        return true;
    }

    private static bool GenerateEncryptionKeyPair(
        Span<byte> publicKeyBuffer,
        Span<byte> secretKeyBuffer)
    {
        if (publicKeyBuffer.Length != NaclNativeMethods.crypto_box_PUBLICKEYBYTES)
        {
            throw new ArgumentException(
                "Invalid public key buffer length.",
                nameof(publicKeyBuffer));
        }

        if (secretKeyBuffer.Length != NaclNativeMethods.crypto_box_SECRETKEYBYTES)
        {
            throw new ArgumentException(
                "Invalid secret key buffer length.",
                nameof(secretKeyBuffer));
        }

        unsafe
        {
            fixed (byte* publicKeyPointer = publicKeyBuffer)
            fixed (byte* secretKeyPointer = secretKeyBuffer)
            {
                int result =
                    NaclNativeMethods.crypto_box_curve25519xsalsa20poly1305_tweet_keypair(
                        (IntPtr)publicKeyPointer,
                        (IntPtr)secretKeyPointer);

                return result == 0;
            }
        }
    }

    private static bool GenerateSigningKeyPair(
        Span<byte> publicKeyBuffer,
        Span<byte> secretKeyBuffer)
    {
        if (publicKeyBuffer.Length != NaclNativeMethods.crypto_sign_PUBLICKEYBYTES)
        {
            throw new ArgumentException(
                "Invalid public key buffer length.",
                nameof(publicKeyBuffer));
        }

        if (secretKeyBuffer.Length != NaclNativeMethods.crypto_sign_SECRETKEYBYTES)
        {
            throw new ArgumentException(
                "Invalid secret key buffer length.",
                nameof(secretKeyBuffer));
        }

        unsafe
        {
            fixed (byte* publicKeyPointer = publicKeyBuffer)
            fixed (byte* secretKeyPointer = secretKeyBuffer)
            {
                int result =
                    NaclNativeMethods.crypto_sign_ed25519_tweet_keypair(
                        (IntPtr)publicKeyPointer,
                        (IntPtr)secretKeyPointer);

                return result == 0;
            }
        }
    }

    private static bool SaveKeyToFile(string filePath, ReadOnlySpan<byte> keyBuffer)
    {
        if (keyBuffer.IsEmpty)
        {
            Console.Error.WriteLine("SaveKeyToFile: empty key buffer.");
            return false;
        }

        if (string.IsNullOrWhiteSpace(filePath))
        {
            Console.Error.WriteLine("SaveKeyToFile: file path is null or empty.");
            return false;
        }

        try
        {
            File.WriteAllBytes(filePath, keyBuffer.ToArray());
            return true;
        }
        catch (Exception exceptionObject)
        {
            Console.Error.WriteLine(
                $"SaveKeyToFile: failed to write key to file '{filePath}': {exceptionObject.Message}");

            return false;
        }
    }
}