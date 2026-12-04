# Employee API

A .NET 8 REST API for employee management. The project demonstrates JWT authentication, refresh-token rotation, role- and policy-based authorization, ownership checks, request rate limiting, and security logging.

## Tech stack

- C# and ASP.NET Core Web API (.NET 8)
- JWT bearer authentication
- BCrypt password and refresh-token hashing
- In-memory sample employee data (no database is configured)
- Swagger / OpenAPI

## Features

- Employee endpoints for listing, viewing, creating, updating, and deleting records
- Login, refresh-token, and logout flows
- Admin and employee roles, with an owner-or-admin authorization policy
- Rate limiting for authentication endpoints
- Logs for authentication failures and forbidden requests
- Companion console API client and a rate-limit tester

> **Sample-data limitation:** Employee records and refresh-token state are held in memory. Data resets when the API restarts, and this repository is a learning project rather than a production-ready identity system.

## Run locally

1. Open a terminal in the **Employee API Server** project directory.
2. Configure a JWT signing secret with .NET User Secrets. Use a randomly generated value of at least 32 UTF-8 bytes; do not commit it to the repository:

   - **dotnet user-secrets init**
   - **dotnet user-secrets set "Jwt:SigningKey" "<your-random-secret-of-at-least-32-bytes>"**

   Alternatively, set the environment variable **Jwt__SigningKey**.
3. Restore and run the API:

   - **dotnet restore**
   - **dotnet run**

The API fails at startup if the signing key is missing or too short. Swagger is enabled in the Development environment.

## Repository layout

- **Employee API Server** — ASP.NET Core API and authorization logic
- **EmployeeAPIClient** — console client for making API requests
- **RateLimitTester** — small client for exercising rate limiting
