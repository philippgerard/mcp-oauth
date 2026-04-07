export function renderLoginPage(opts: {
  serviceName: string;
  pendingId: string;
  error?: string;
}): string {
  return `<!DOCTYPE html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${opts.serviceName} – Authorization</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f5f5f5; display: flex; justify-content: center; align-items: center; min-height: 100vh; }
    .card { background: white; border-radius: 12px; box-shadow: 0 2px 16px rgba(0,0,0,0.1); padding: 2rem; width: 100%; max-width: 380px; }
    h1 { font-size: 1.3rem; margin-bottom: 0.5rem; color: #1a1a1a; }
    .subtitle { color: #666; font-size: 0.9rem; margin-bottom: 1.5rem; }
    .error { background: #fee; color: #c00; padding: 0.75rem; border-radius: 6px; margin-bottom: 1rem; font-size: 0.85rem; }
    label { display: block; font-size: 0.85rem; color: #333; margin-bottom: 0.25rem; font-weight: 500; }
    input[type="text"], input[type="password"] { width: 100%; padding: 0.6rem; border: 1px solid #ddd; border-radius: 6px; font-size: 0.95rem; margin-bottom: 1rem; }
    input:focus { outline: none; border-color: #4a90d9; box-shadow: 0 0 0 2px rgba(74,144,217,0.2); }
    button { width: 100%; padding: 0.7rem; background: #1a1a1a; color: white; border: none; border-radius: 6px; font-size: 0.95rem; cursor: pointer; font-weight: 500; }
    button:hover { background: #333; }
  </style>
</head>
<body>
  <div class="card">
    <h1>${opts.serviceName}</h1>
    <p class="subtitle">Authorize access to this service</p>
    ${opts.error ? `<div class="error">${opts.error}</div>` : ''}
    <form method="POST" action="/login">
      <input type="hidden" name="pending_id" value="${opts.pendingId}">
      <label for="username">Username</label>
      <input type="text" id="username" name="username" required autocomplete="username">
      <label for="password">Password</label>
      <input type="password" id="password" name="password" required autocomplete="current-password">
      <button type="submit">Authorize</button>
    </form>
  </div>
</body>
</html>`;
}
