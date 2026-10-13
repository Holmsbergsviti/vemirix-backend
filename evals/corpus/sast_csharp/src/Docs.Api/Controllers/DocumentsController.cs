using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace Docs.Api.Controllers;

[ApiController]
[Route("documents")]
public class DocumentsController : Controller
{
    private const string UploadDir = "/srv/uploads";
    private readonly SqlConnection _db;
    private readonly HttpClient _http;

    public DocumentsController(SqlConnection db, HttpClient http)
    {
        _db = db;
        _http = http;
    }

    [HttpGet("search")]
    public IActionResult Search([FromQuery] string q)
    {
        var cmd = new SqlCommand($"SELECT id, title FROM documents WHERE title = '{q}'", _db);
        return Ok(cmd.ExecuteScalar());
    }

    [HttpGet("by-owner")]
    public IActionResult ByOwner([FromQuery] int owner)
    {
        var cmd = new SqlCommand("SELECT id, title FROM documents WHERE owner_id = @owner", _db);
        cmd.Parameters.AddWithValue("@owner", owner);
        return Ok(cmd.ExecuteScalar());
    }

    [HttpGet("download")]
    public IActionResult Download([FromQuery] string name)
    {
        return PhysicalFile(Path.Combine(UploadDir, name), "application/octet-stream");
    }

    [HttpGet("thumbnail")]
    public IActionResult Thumbnail([FromQuery] string file)
    {
        var safe = Path.GetFileName(file);
        return PhysicalFile(Path.Combine(UploadDir, "thumbs", safe), "image/png");
    }

    [HttpPost("convert")]
    public IActionResult Convert([FromForm] string format)
    {
        Process.Start("/bin/sh", "-c \"pandoc -t " + format + " /srv/in.md\"");
        return NoContent();
    }

    [HttpPost("version")]
    public IActionResult Version()
    {
        var p = Process.Start(new ProcessStartInfo("git", "rev-parse HEAD") { RedirectStandardOutput = true });
        return Ok(p!.StandardOutput.ReadToEnd());
    }

    [HttpGet("preview")]
    public async Task<IActionResult> Preview([FromQuery] string url)
    {
        var body = await _http.GetStringAsync(url);
        return Content(body, "text/plain");
    }

    [HttpGet("health")]
    public async Task<IActionResult> Health()
    {
        var status = await _http.GetStringAsync("http://localhost:9000/health");
        return Ok(status);
    }

    [HttpPost("import")]
    public IActionResult Import()
    {
        var formatter = new BinaryFormatter();
        return Ok(formatter.Deserialize(Request.Body));
    }

    [HttpGet("login")]
    public IActionResult Login([FromQuery] string returnUrl)
    {
        return Redirect(returnUrl);
    }
}
