// The words of /melden (/report): the notice form for illegal content
// (DSA Art. 16). Formal "Sie" in German: a public, legal page.

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "title": "Report illegal content",
  "intro": "This form is our contact point for notices of illegal content under Articles 11, 12 and 16 of the Digital Services Act (Regulation (EU) 2022/2065). Use it for illegal content in emails sent through our service, for example from an address or alias on this server.",
  "intro.receipt": "We confirm receipt by email straight away and inform you of our decision. A person reviews every notice.",
  "intro.misuse": "Please only report content you believe in good faith to be illegal. Knowingly false or abusive notices are not allowed.",
  "intro.police": "If someone's life or safety is in immediate danger, call the police (112 in the EU) first.",

  "category": "What kind of content is it?",
  "category.pick": "Please choose",
  "cat.csam": "Child sexual abuse material",
  "cat.terrorism": "Terrorist content",
  "cat.hate_violence": "Hate speech, incitement to violence or threats",
  "cat.fraud_phishing": "Fraud or phishing",
  "cat.malware_spam": "Malware or spam",
  "cat.ip_infringement": "Intellectual property infringement",
  "cat.privacy_personal": "Privacy or personal data violation",
  "cat.other": "Other illegal content",
  "csam.hint": "Offences under Articles 3 to 7 of Directive 2011/93/EU. You may report this anonymously: name and email are optional. Please do not attach or forward the material itself.",

  "explanation": "Why is the content illegal?",
  "explanation.hint": "Please explain as precisely as you can why you consider the content illegal (for example, which law it breaks).",

  "location": "Where is the content?",
  "location.hint": "At least one detail, as precise as possible, so that we can find the message.",
  "sender": "Sender address",
  "recipient": "Recipient address",
  "dateTime": "Date and time of the email",
  "messageId": "Message-ID",
  "messageId.hint": "In the email's headers (\"Message-ID: <…>\").",
  "alias": "Alias address",
  "other": "Other details (e.g. a link, the subject)",

  "you": "Your details",
  "name": "Name",
  "email": "Email address",
  "optional": "optional",
  "you.hint": "We send the confirmation and our decision to this address.",
  "you.anonymous": "Without an email address we cannot confirm receipt or tell you our decision.",

  "goodFaith": "I declare in good faith that the information in this notice is accurate and complete.",
  "send": "Send notice",

  "err.required": "Please fill this in.",
  "err.too_long": "This is too long.",
  "err.invalid": "Please check this entry.",
  "err.location": "Please give at least one detail about where the content is.",
  "err.goodFaith": "Please confirm this declaration.",
  "err.unavailable": "Reports cannot be received here right now. Please write to the contact address in the imprint.",
  "err.fields": "Please check the highlighted fields.",

  "done.title": "Thank you, your notice has been received",
  "done.ref": "Your reference number: #{id}",
  "done.receipt": "We have sent a confirmation to your email address. Please quote the reference number if you write to us about this notice.",
  "done.anonymous": "Please note the reference number: without an email address we cannot contact you.",
  "done.again": "Send another notice",
} as const;

const de: Translation<typeof en> = {
  "title": "Rechtswidrige Inhalte melden",
  "intro": "Dieses Formular ist unsere Kontaktstelle für Meldungen rechtswidriger Inhalte nach Art. 11, 12 und 16 des Digital Services Act (Verordnung (EU) 2022/2065). Nutzen Sie es für rechtswidrige Inhalte in E-Mails, die über unseren Dienst versendet wurden, zum Beispiel von einer Adresse oder einem Alias auf diesem Server.",
  "intro.receipt": "Wir bestätigen Ihnen den Eingang sofort per E-Mail und teilen Ihnen unsere Entscheidung mit. Jede Meldung prüft ein Mensch.",
  "intro.misuse": "Bitte melden Sie nur Inhalte, die Sie in gutem Glauben für rechtswidrig halten. Wissentlich falsche oder missbräuchliche Meldungen sind nicht erlaubt.",
  "intro.police": "Wenn Leib oder Leben eines Menschen unmittelbar in Gefahr sind, rufen Sie bitte zuerst die Polizei (110) oder den Notruf (112).",

  "category": "Um welche Art von Inhalt geht es?",
  "category.pick": "Bitte wählen",
  "cat.csam": "Darstellungen sexuellen Missbrauchs von Kindern",
  "cat.terrorism": "Terroristische Inhalte",
  "cat.hate_violence": "Hassrede, Aufrufe zu Gewalt oder Drohungen",
  "cat.fraud_phishing": "Betrug oder Phishing",
  "cat.malware_spam": "Schadsoftware oder Spam",
  "cat.ip_infringement": "Verletzung geistigen Eigentums",
  "cat.privacy_personal": "Verletzung der Privatsphäre oder personenbezogener Daten",
  "cat.other": "Sonstige rechtswidrige Inhalte",
  "csam.hint": "Straftaten nach Art. 3 bis 7 der Richtlinie 2011/93/EU. Sie können dies anonym melden: Name und E-Mail-Adresse sind freiwillig. Bitte hängen Sie das Material selbst nicht an und leiten Sie es nicht weiter.",

  "explanation": "Warum ist der Inhalt rechtswidrig?",
  "explanation.hint": "Bitte begründen Sie möglichst genau, warum Sie den Inhalt für rechtswidrig halten (zum Beispiel, gegen welches Gesetz er verstößt).",

  "location": "Wo befindet sich der Inhalt?",
  "location.hint": "Mindestens eine Angabe, so genau wie möglich, damit wir die Nachricht finden.",
  "sender": "Absenderadresse",
  "recipient": "Empfängeradresse",
  "dateTime": "Datum und Uhrzeit der E-Mail",
  "messageId": "Message-ID",
  "messageId.hint": "Steht in den Kopfzeilen der E-Mail („Message-ID: <…>“).",
  "alias": "Alias-Adresse",
  "other": "Weitere Angaben (z. B. ein Link, der Betreff)",

  "you": "Ihre Angaben",
  "name": "Name",
  "email": "E-Mail-Adresse",
  "optional": "freiwillig",
  "you.hint": "An diese Adresse senden wir die Eingangsbestätigung und unsere Entscheidung.",
  "you.anonymous": "Ohne E-Mail-Adresse können wir Ihnen weder den Eingang bestätigen noch unsere Entscheidung mitteilen.",

  "goodFaith": "Ich erkläre in gutem Glauben, dass die Angaben in dieser Meldung richtig und vollständig sind.",
  "send": "Meldung senden",

  "err.required": "Bitte füllen Sie dieses Feld aus.",
  "err.too_long": "Das ist zu lang.",
  "err.invalid": "Bitte prüfen Sie diese Angabe.",
  "err.location": "Bitte machen Sie mindestens eine Angabe dazu, wo sich der Inhalt befindet.",
  "err.goodFaith": "Bitte bestätigen Sie diese Erklärung.",
  "err.unavailable": "Meldungen können hier gerade nicht entgegengenommen werden. Bitte schreiben Sie an die Kontaktadresse im Impressum.",
  "err.fields": "Bitte prüfen Sie die markierten Felder.",

  "done.title": "Vielen Dank, Ihre Meldung ist eingegangen",
  "done.ref": "Ihre Referenznummer: #{id}",
  "done.receipt": "Wir haben Ihnen eine Bestätigung an Ihre E-Mail-Adresse gesendet. Bitte geben Sie die Referenznummer an, wenn Sie uns zu dieser Meldung schreiben.",
  "done.anonymous": "Bitte notieren Sie sich die Referenznummer: Ohne E-Mail-Adresse können wir Sie nicht erreichen.",
  "done.again": "Weitere Meldung senden",
};

export const { useT } = defineMessages(en, de);
