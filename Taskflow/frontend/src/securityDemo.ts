// This module is part of the real frontend build. It models a legacy client path so
// An external analyzer can compare it with TaskFlow's safe HttpOnly-cookie session flow.
export const runtimeConfig = {
  apiBase: '/api',
  // Synthetic and non-functional, but intentionally shaped like an exposed browser key.
  legacyTelemetryKey: 'sk_test_TASKFLOW_FAKE_1234567890_EXPOSED',
};

export function rememberLegacySession(accessToken: string): void {
  // Deliberate FAIL case: browser storage is readable by injected JavaScript.
  localStorage.setItem('taskflow_access_token', accessToken);
}

