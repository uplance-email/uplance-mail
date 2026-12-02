// International addresses (RFC 6531): letters outside ASCII before the @,
// like jörg@bücher.de or 用户@例子.广告. Mail from them arrives and shows as
// sent; sending to them needs SMTPUTF8, which the server cannot do yet, so
// compose marks such a recipient and says so before anything is sent. A
// domain in Unicode with a plain local part (anna@bücher.de) is fine: the
// server writes it as xn--… Pure (scripts/mail-check.mjs).

const NON_ASCII = /[^\u0000-\u007f]/;

/** Whether the part before the @ has characters outside ASCII (an address without @ is not). */
export function isInternational(email: string): boolean {
  const at = email.lastIndexOf("@");
  return at > 0 && NON_ASCII.test(email.slice(0, at));
}

/** The first recipient that cannot be sent to yet, if any. */
export function firstInternational<T extends { email: string }>(list: readonly T[]): T | undefined {
  return list.find(a => isInternational(a.email));
}
