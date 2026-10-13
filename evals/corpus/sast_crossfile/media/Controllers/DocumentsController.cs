using System;
using Microsoft.AspNetCore.Mvc;
using Media.Services;

namespace Media.Controllers
{
    [ApiController]
    [Route("documents")]
    public class DocumentsController : ControllerBase
    {
        private readonly DocumentStore _store;

        public DocumentsController(DocumentStore store) => _store = store;

        [HttpGet("raw")]
        public IActionResult Raw([FromQuery] string path)
        {
            return Content(_store.ReadDocument(path));
        }

        [HttpGet("{itemId}/similar")]
        public IActionResult Similar([FromRoute] Guid itemId)
        {
            return Content(_store.ReadCache(itemId));
        }
    }
}
