using System.Net.Http;
using System.Security.Cryptography;

namespace Docs.Api;

public static class Billing
{
    public static HttpClient Client()
    {
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true,
        };
        return new HttpClient(handler);
    }

    public static ICryptoTransform LegacyEncryptor(byte[] key)
    {
        var des = TripleDES.Create();
        des.Key = key;
        return des.CreateEncryptor();
    }

    public static AesGcm Encryptor(byte[] key) => new AesGcm(key, 16);
}
