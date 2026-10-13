using Microsoft.AspNetCore.Mvc;

namespace Docs.Api.Controllers;

public class AccountController : Controller
{
    [HttpGet("account/login")]
    public IActionResult Login([FromQuery] string returnUrl)
    {
        if (Url.IsLocalUrl(returnUrl))
        {
            return Redirect(returnUrl);
        }
        return RedirectToAction("Index", "Home");
    }
}
