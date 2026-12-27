# Aura Auth

An authentication service with browser pages for sign-in, registration, and account management.

## Preview

[![Aura Auth email and password sign-in screen](screenshots/preview.jpg)](screenshots/preview.jpg)

The screenshot shows the standalone sign-in page before credentials are entered. It does not exercise a live account.

## Preview the interface

Run `python -m http.server 8000 --bind 127.0.0.1 --directory public` and open [the sign-in page](http://127.0.0.1:8000/auth.html). The static server only displays the interface. Authentication requires the application server and its configured database.

The server entry point is `index.ts`. Application routes are in `src/app.ts`, and database setup lives under `src/db/`.
