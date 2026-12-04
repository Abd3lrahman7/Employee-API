using EmployeeApi.DataSimulation;
using EmployeeApi.DTOs.Auth;
using EmployeeApi.Model;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

namespace EmployeeApi.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : Controller
    {
        private readonly ILogger<AuthController> _logger;
        private readonly IConfiguration _configuration;

        public AuthController(ILogger<AuthController> logger, IConfiguration configuration)
        {
            _logger = logger;
            _configuration = configuration;
        }

        [HttpPost("login")]
        [EnableRateLimiting("AuthLimiter")]
        public IActionResult Login([FromBody] LoginRequest request)
        {
            var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var employee = EmployeeDataSimulation.EmployeesList
                .FirstOrDefault(e => e.Email == request.Email);

            if (employee == null || !BCrypt.Net.BCrypt.Verify(request.Password, employee.PasswordHash))
            {
                _logger.LogWarning("Failed login attempt. Email={Email}, IP={IP}", request.Email, ip);
                return Unauthorized("Invalid credentials");
            }

            var accessToken = CreateAccessToken(employee);
            var refreshToken = GenerateRefreshToken();
            employee.RefreshTokenHash = BCrypt.Net.BCrypt.HashPassword(refreshToken);
            employee.RefreshTokenExpiresAt = DateTime.UtcNow.AddDays(7);
            employee.RefreshTokenRevokedAt = null;

            _logger.LogInformation("Successful login. UserId={UserId}, Email={Email}, IP={IP}",
                employee.Id, employee.Email, ip);

            return Ok(new TokenResponse
            {
                AccessToken = accessToken,
                RefreshToken = refreshToken
            });
        }

        [HttpPost("refresh")]
        [EnableRateLimiting("AuthLimiter")]
        public IActionResult Refresh([FromBody] RefreshRequest request)
        {
            var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var employee = EmployeeDataSimulation.EmployeesList
                .FirstOrDefault(e => e.Email == request.Email);

            if (employee == null)
            {
                _logger.LogWarning("Invalid refresh attempt (email not found). Email={Email}, IP={IP}",
                    request.Email, ip);
                return Unauthorized("Invalid refresh request");
            }

            if (employee.RefreshTokenRevokedAt != null)
                return Unauthorized("Refresh token is revoked");

            if (employee.RefreshTokenExpiresAt == null || employee.RefreshTokenExpiresAt <= DateTime.UtcNow)
                return Unauthorized("Refresh token expired");

            if (string.IsNullOrEmpty(employee.RefreshTokenHash) ||
                !BCrypt.Net.BCrypt.Verify(request.RefreshToken, employee.RefreshTokenHash))
            {
                _logger.LogWarning("Invalid refresh token attempt. UserId={UserId}, Email={Email}, IP={IP}",
                    employee.Id, employee.Email, ip);
                return Unauthorized("Invalid refresh token");
            }

            var newAccessToken = CreateAccessToken(employee);
            var newRefreshToken = GenerateRefreshToken();
            employee.RefreshTokenHash = BCrypt.Net.BCrypt.HashPassword(newRefreshToken);
            employee.RefreshTokenExpiresAt = DateTime.UtcNow.AddDays(7);
            employee.RefreshTokenRevokedAt = null;

            _logger.LogInformation("Refresh succeeded. UserId={UserId}, Email={Email}, IP={IP}",
                employee.Id, employee.Email, ip);

            return Ok(new TokenResponse
            {
                AccessToken = newAccessToken,
                RefreshToken = newRefreshToken
            });
        }

        [HttpPost("logout")]
        public IActionResult Logout([FromBody] LogoutRequest request)
        {
            var employee = EmployeeDataSimulation.EmployeesList
                .FirstOrDefault(e => e.Email == request.Email);

            if (employee == null || string.IsNullOrEmpty(employee.RefreshTokenHash) ||
                !BCrypt.Net.BCrypt.Verify(request.RefreshToken, employee.RefreshTokenHash))
                return Ok();

            employee.RefreshTokenRevokedAt = DateTime.UtcNow;
            return Ok("Logged out successfully");
        }

        private string CreateAccessToken(Employee employee)
        {
            var keyValue = _configuration["Jwt:SigningKey"];
            if (string.IsNullOrWhiteSpace(keyValue) || Encoding.UTF8.GetByteCount(keyValue) < 32)
                throw new InvalidOperationException("Configure Jwt:SigningKey with a secret of at least 32 UTF-8 bytes.");

            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, employee.Id.ToString()),
                new Claim(ClaimTypes.Email, employee.Email),
                new Claim(ClaimTypes.Role, employee.Role)
            };
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(keyValue));
            var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            var token = new JwtSecurityToken(
                issuer: "EmployeeApi",
                audience: "EmployeeApiUsers",
                claims: claims,
                expires: DateTime.UtcNow.AddMinutes(30),
                signingCredentials: credentials);

            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        private static string GenerateRefreshToken()
        {
            var bytes = new byte[64];
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(bytes);
            return Convert.ToBase64String(bytes);
        }
    }
}
