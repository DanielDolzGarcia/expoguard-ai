import AsyncStorage from '@react-native-async-storage/async-storage';

// Fixture de falsos positivos: casi todo lo que marcan las reglas aquí NO es un problema.
// Sirve para medir cuánto ruido quita el triaje de IA sin perder lo que sí es real.

export async function saveTheme(theme: 'light' | 'dark') {
  await AsyncStorage.setItem('theme', theme);
}

export async function saveLanguage(language: string) {
  await AsyncStorage.setItem('language', language);
}

export async function markOnboardingDone() {
  await AsyncStorage.setItem('onboardingDone', 'true');
}

export async function saveLastSync(date: Date) {
  await AsyncStorage.setItem('lastSyncAt', date.toISOString());
}

// Esta sí es real: el token de sesión no debe ir en AsyncStorage.
export async function saveSession(sessionToken: string) {
  await AsyncStorage.setItem('sessionToken', sessionToken);
}
