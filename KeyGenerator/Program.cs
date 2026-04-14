internal static class Program
{
    private static int Main()
    {
        try
        {
            bool isSuccessful = KeyGenerator.GenerateAllKeys();

            if (!isSuccessful)
            {
                Console.Error.WriteLine("Key generation failed.");
                return 1;
            }

            Console.WriteLine("All kernel and user keys generated successfully.");
            return 0;
        }
        catch (Exception exceptionObject)
        {
            Console.Error.WriteLine($"Unexpected error: {exceptionObject}");
            return 1;
        }
    }
}