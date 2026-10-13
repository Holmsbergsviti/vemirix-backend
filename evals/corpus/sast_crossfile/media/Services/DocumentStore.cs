using System;
using System.IO;

namespace Media.Services
{
    public class DocumentStore
    {
        private readonly string _root = "/srv/documents";

        public string ReadDocument(string relativePath)
        {
            return File.ReadAllText(Path.Combine(_root, relativePath));
        }

        public string ReadCache(Guid itemId)
        {
            return File.ReadAllText(Path.Combine(_root, "cache", $"{itemId}.json"));
        }
    }
}
