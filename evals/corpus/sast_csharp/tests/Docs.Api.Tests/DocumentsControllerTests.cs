using System.Diagnostics;

public class DocumentsControllerTests
{
    public void Cleanup(string dir) => Process.Start("/bin/sh", "-c \"rm -rf " + dir + "\"");
}
