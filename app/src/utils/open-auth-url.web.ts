export async function openAuthUrl(url: string): Promise<void> {
  if (typeof window !== 'undefined') {
    window.location.assign(url);
  }
}
