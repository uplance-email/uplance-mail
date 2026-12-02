// Mirrors internal/dav/api.go.

export type TypedValue = { type: string; value: string };

export type PostalAddress = { type: string; street: string; city: string; region: string; postalCode: string; country: string };

export type ContactFields = {
  fullName: string;
  givenName: string;
  familyName: string;
  nickname: string;
  emails: TypedValue[];
  phones: TypedValue[];
  org: string;
  title: string;
  birthday: string;
  note: string;
  addresses: PostalAddress[];
  urls: string[];
  /** vCard CATEGORIES. */
  categories: string[];
};

export type Contact = ContactFields & { id: number; bookId: number; uid: string; hasPhoto: boolean; updatedAt: string };

export type ContactInput = ContactFields & { bookId?: number };

export type AddressBook = { id: number; name: string; displayName: string; description: string; count: number; url: string };

export type ImportResult = { created: number; updated: number; skipped: number };

export function emptyContact(): ContactFields {
  return { fullName: "", givenName: "", familyName: "", nickname: "", emails: [], phones: [], org: "", title: "", birthday: "", note: "", addresses: [], urls: [], categories: [] };
}

export type Group = { name: string; count: number };

export type Duplicate = { email: string; ids: number[]; names: string[] };

export type DavInfo = { server: string; principalUrl: string; carddavUrl: string; caldavUrl: string; username: string };
