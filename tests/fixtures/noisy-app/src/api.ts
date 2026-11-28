// Fixture de falsos positivos (claves falsas).

// Nombre de una cabecera HTTP, no un secreto: la regla de alta entropía lo marca por el nombre de la variable.
const apiKeyHeaderName = 'X-Client-Api-Key-Header-V2';

export function log(cardCount: number, sessionCount: number) {
  // Son contadores, no datos sensibles: la regla los marca por el nombre.
  console.log('tarjetas guardadas:', cardCount);
  console.log('sesiones activas:', sessionCount);
}

// Esta sí es real: la contraseña acaba en el log del dispositivo.
export function login(email: string, password: string) {
  console.log('login', email, password);
  return fetch('https://api.noisyshop.example/login', {
    method: 'POST',
    headers: { [apiKeyHeaderName]: 'public-client' },
    body: JSON.stringify({ email, password }),
  });
}
