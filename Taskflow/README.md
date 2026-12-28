# TaskFlow

TaskFlow is a small, responsive task-management web app built with **React, TypeScript, Vite, Tailwind CSS, Express, and SQLite**. It works independently of Vision Quest. I use it as a controlled local application for testing security-analysis policies later.

## Requirements

- **Node.js 20.19+** and npm (npm 10 recommended).
- Linux, macOS, or Windows with a compatible Node installation. The scripts were originally developed for a Linux/Ubuntu environment.
- If `better-sqlite3` cannot use a prebuilt binary on Ubuntu, install native build tools: `sudo apt install build-essential python3`.

## Run the normal application (no Vision Quest required)

From the **TaskFlow project root**, open a terminal:

```bash
npm ci
npm run dev
```

Open your browser at **http://127.0.0.1:5173**. The backend listens at **http://127.0.0.1:3001** and Vite proxies `/api` requests to it. For a quick backend health check, visit **http://127.0.0.1:3001/api/health**.

Use the **Register** screen to create a test user, then **Log in** and manage tasks: add, list, mark complete, and delete. User data is stored locally in `backend/data/taskflow.sqlite` (created automatically). **Use test credentials, not personal passwords.**

Stop the development server with **Ctrl+C**. TaskFlow is a local web app; it is **not deployed to a public internet URL** by these commands.

### If the page does not open

- Confirm `npm ci` finished without errors and that both `API` and `WEB` processes appear after `npm run dev`.
- Make sure ports **5173** and **3001** are free.
- Open `http://127.0.0.1:5173` **on the same computer**, not on a different phone/network.
- If SQLite's native dependency fails to install, use a supported Node.js version and the build tools mentioned above, then rerun `npm ci`.

## Check functionality

```bash
npm test       # Backend functional and security-lab integration tests
npm run build # Production frontend build (not deployment)
```

`npm run start` starts only the backend; it does not serve the frontend build. `npm run dev` is the command for the full local UI.

## Security laboratory: optional, backend only

**Normal mode** keeps the deliberately unsafe HTTP routes disabled. You do **not** need lab mode to use TaskFlow.

To deliberately start the **backend only** with laboratory endpoints enabled, stop any existing backend first and run:

```bash
npm run security:demo
```

It binds to `127.0.0.1:3001`. It does **not** start the React frontend. If you want the frontend as well, open a second terminal in TaskFlow root and run:

```bash
npm run dev -w frontend
```

**Never use security demo mode on a published service, public host, or tunnel.** It includes deliberate missing protections for controlled verification and must be used with disposable test data. Stop with Ctrl+C.

The lab examples include a synthetic frontend key, an unthrottled lab login, broken ownership checking in a lab DELETE endpoint, constrained `eval`, a deliberately old `lodash` dependency, a missing-headers endpoint, and synthetic secret-bearing log data. These are teaching fixtures and **not production-ready patterns**.

## Future Vision Quest integration

TaskFlow has **not** installed Vision Quest in this ZIP. The [`security/` directory](security/) prepares a first `.vq` policy, a matrix of all 64 contract IDs, and a record of expected scenarios. **No verifier is marked as run or passed yet.**

When ready, install your own Vision Quest `.tgz` development package and follow [`security/README.md`](security/README.md). Some security checks need local authorized HTTP endpoints or additional evidence. There is no requirement to introduce 64 vulnerabilities.

## Project structure

```text
frontend/                 React + TypeScript + Vite + Tailwind UI
backend/src/              Express routes, authentication, database setup
backend/tests/            Backend functional and controlled lab tests
backend/logs/             Synthetic log fixture for security review
backend/security-advisories.json  Local evidence fixture
security/                 Pending Vision Quest policies and coverage matrix
```

## Notes

- The SQLite database is local and excluded from version control.
- Dependencies (`node_modules`), frontend builds (`frontend/dist`), and generated runtime reports (`.visionquest`) are not included in this distributable ZIP. Recreate dependencies with `npm ci`.
- This project is for local demonstration. Do not treat the intentional weaknesses as production-safe configurations.
