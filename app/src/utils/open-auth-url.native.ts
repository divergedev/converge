import * as WebBrowser from 'expo-web-browser';

export async function openAuthUrl(url: string): Promise<void> {
  await WebBrowser.openBrowserAsync(url);
}
