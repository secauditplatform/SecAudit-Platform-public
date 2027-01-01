let requestLocale = "en";

export function setRequestLocale(locale: string) {
  requestLocale = locale;
}

export function getRequestLocale() {
  return requestLocale;
}
