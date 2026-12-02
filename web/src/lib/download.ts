// Downloads started from code: a file made in the page (a sealed export,
// assembled from decrypted data) or a URL of ours.

function click(href: string, name?: string) {
  const a = document.createElement("a");
  a.href = href;
  if (name !== undefined) a.download = name;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

/** Saves text made in the page as a file. */
export function saveFile(name: string, data: string, type: string): void {
  const url = URL.createObjectURL(new Blob([data], { type }));
  click(url, name);
  setTimeout(() => URL.revokeObjectURL(url), 30_000);
}

/** Downloads one of our URLs (it answers with Content-Disposition: attachment). */
export function downloadUrl(href: string): void {
  click(href, "");
}
