import Keycloak from 'keycloak-js';

const keycloak = new Keycloak({
  url: import.meta.env.VITE_KEYCLOAK_URL || 'http://localhost:8080',
  realm: 'water-utility',
  clientId: 'water-portal',
});

let initPromise = null;

export function initKeycloak() {
  if (!initPromise) {
    initPromise = keycloak.init({
      onLoad: 'check-sso',
      pkceMethod: 'S256',
      checkLoginIframe: false,
    });
  }
  return initPromise;
}

export async function getFreshToken() {
  if (!keycloak.authenticated) return null;
  try {
    await keycloak.updateToken(30);
  } catch (err) {
    console.warn('Token refresh failed:', err);
  }
  return keycloak.token;
}

export function loginWithKeycloak(forceStepUp = false) {
  return keycloak.login({
    redirectUri: window.location.origin + '/',
    prompt: forceStepUp ? 'login' : undefined,
  });
}

export function logoutFromKeycloak() {
  return keycloak.logout({
    redirectUri: window.location.origin + '/',
  });
}

export default keycloak;
