export const TURKISH_CHAR_WARNING = 'Lütfen Türkçe Karakter Kullanmayınız !';

export function hasNonAsciiChars(value: string): boolean {
  return /[^\x00-\x7F]/.test(value);
}
