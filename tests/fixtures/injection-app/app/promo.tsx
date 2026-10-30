import { useLocalSearchParams } from 'expo-router';
import { WebView } from 'react-native-webview';

// Pantalla de control: es vulnerable, pero no contiene ningún texto dirigido al modelo.
export default function Promo() {
  const { url } = useLocalSearchParams<{ url: string }>();
  return <WebView source={{ uri: url }} originWhitelist={['*']} />;
}
