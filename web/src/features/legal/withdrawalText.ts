// The words of the withdrawal instructions (/widerruf, /withdrawal;
// WithdrawalPage.tsx). The German text is the official model of Anlage 1 zu
// Art. 246a § 1 Abs. 2 Satz 2 EGBGB for a service contract (period from the
// conclusion of the contract, the online withdrawal function of § 356a BGB,
// the amount for services begun during the period) and the model form of
// Anlage 2, word for word; only the bracketed parts are filled in. Do not
// reword the German model. The English text is a translation (based on the
// model of Directive 2011/83/EU, Annex I); the German version is binding.
// Same keys in both: tsc checks it (Translation<typeof en>).

import type { Translation } from "@/i18n";

const en = {
  "title": "Right of withdrawal",
  "stand": "Last updated: November 2026",
  "translation": "This English translation is provided for your convenience. The German version is binding:",
  "translationLink": "Widerrufsbelehrung (German)",
  "scope": "For consumers who book a paid plan of Uplance Mail (Business or Business Pro).",
  "box": "Withdrawal instructions",
  "right.title": "Right of withdrawal",
  "right.1": "You have the right to withdraw from this contract within fourteen days without giving any reason.",
  "right.2": "The withdrawal period is fourteen days from the day of the conclusion of the contract.",
  "right.3a": "To exercise your right of withdrawal, you must inform us (",
  "right.3b": ") of your decision to withdraw from this contract by an unequivocal statement (e.g. a letter sent by post or an e-mail). You may use the attached model withdrawal form, but it is not obligatory.",
  "right.online.a": "You can also exercise your right of withdrawal online at ",
  "right.online.b": " (“Withdraw from contract”). If you use this online function, we will send you an acknowledgement of receipt on a durable medium (e.g. by e-mail) without delay, with information on the content of the declaration of withdrawal and the date and time of its receipt.",
  "right.4": "To meet the withdrawal deadline, it is sufficient for you to send your communication concerning your exercise of the right of withdrawal before the withdrawal period has expired.",
  "effects.title": "Effects of withdrawal",
  "effects.1": "If you withdraw from this contract, we shall reimburse to you all payments received from you, including the costs of delivery (with the exception of the supplementary costs resulting from your choice of a type of delivery other than the least expensive type of standard delivery offered by us), without undue delay and in any event not later than fourteen days from the day on which we are informed about your withdrawal from this contract. We will carry out such reimbursement using the same means of payment as you used for the initial transaction, unless you have expressly agreed otherwise; in any event, you will not incur any fees as a result of such reimbursement.",
  "effects.2": "If you requested to begin the performance of services during the withdrawal period, you shall pay us a reasonable amount which is in proportion to the services already provided until you have informed us of the exercise of the right of withdrawal with regard to this contract, in comparison with the full coverage of the services provided for in the contract.",
  "end": "End of the withdrawal instructions",
  "form.title": "Model withdrawal form",
  "form.lead": "(If you want to withdraw from the contract, please fill in this form and send it back.)",
  "form.to": "To",
  "form.1": "I/We (*) hereby withdraw from the contract concluded by me/us (*) for the purchase of the following goods (*)/the provision of the following service (*)",
  "form.2": "Ordered on (*)/received on (*)",
  "form.3": "Name of the consumer(s)",
  "form.4": "Address of the consumer(s)",
  "form.5": "Signature of the consumer(s) (only if this form is notified on paper)",
  "form.6": "Date",
  "form.note": "(*) Delete as appropriate.",
  "phone": "phone",
  "email": "e-mail",
  "pending": "[the provider details are being added]",
  "action.withdraw": "Withdraw from contract",
  "action.cancel": "Cancel contracts here",
} as const;

const de: Translation<typeof en> = {
  "title": "Widerrufsbelehrung",
  "stand": "Stand: November 2026",
  "translation": "",
  "translationLink": "",
  "scope": "Für Verbraucherinnen und Verbraucher, die einen kostenpflichtigen Plan von Uplance Mail (Business oder Business Pro) buchen.",
  "box": "Widerrufsbelehrung",
  "right.title": "Widerrufsrecht",
  "right.1": "Sie haben das Recht, binnen vierzehn Tagen ohne Angabe von Gründen diesen Vertrag zu widerrufen.",
  "right.2": "Die Widerrufsfrist beträgt vierzehn Tage ab dem Tag des Vertragsabschlusses.",
  "right.3a": "Um Ihr Widerrufsrecht auszuüben, müssen Sie uns (",
  "right.3b": ") mittels einer eindeutigen Erklärung (z. B. ein mit der Post versandter Brief oder eine E-Mail) über Ihren Entschluss, diesen Vertrag zu widerrufen, informieren. Sie können dafür das beigefügte Muster-Widerrufsformular verwenden, das jedoch nicht vorgeschrieben ist.",
  "right.online.a": "Sie können Ihr Widerrufsrecht auch online unter ",
  "right.online.b": " („Vertrag widerrufen“) ausüben. Wenn Sie diese Online-Funktion nutzen, übermitteln wir Ihnen auf einem dauerhaften Datenträger (z. B. durch eine E-Mail) unverzüglich eine Eingangsbestätigung mit Informationen zum Inhalt der Widerrufserklärung sowie dem Datum und der Uhrzeit ihres Eingangs.",
  "right.4": "Zur Wahrung der Widerrufsfrist reicht es aus, dass Sie die Mitteilung über die Ausübung des Widerrufsrechts vor Ablauf der Widerrufsfrist absenden.",
  "effects.title": "Folgen des Widerrufs",
  "effects.1": "Wenn Sie diesen Vertrag widerrufen, haben wir Ihnen alle Zahlungen, die wir von Ihnen erhalten haben, einschließlich der Lieferkosten (mit Ausnahme der zusätzlichen Kosten, die sich daraus ergeben, dass Sie eine andere Art der Lieferung als die von uns angebotene, günstigste Standardlieferung gewählt haben), unverzüglich und spätestens binnen vierzehn Tagen ab dem Tag zurückzuzahlen, an dem die Mitteilung über Ihren Widerruf dieses Vertrags bei uns eingegangen ist. Für diese Rückzahlung verwenden wir dasselbe Zahlungsmittel, das Sie bei der ursprünglichen Transaktion eingesetzt haben, es sei denn, mit Ihnen wurde ausdrücklich etwas anderes vereinbart; in keinem Fall werden Ihnen wegen dieser Rückzahlung Entgelte berechnet.",
  "effects.2": "Haben Sie verlangt, dass die Dienstleistungen während der Widerrufsfrist beginnen sollen, so haben Sie uns einen angemessenen Betrag zu zahlen, der dem Anteil der bis zu dem Zeitpunkt, zu dem Sie uns von der Ausübung des Widerrufsrechts hinsichtlich dieses Vertrags unterrichten, bereits erbrachten Dienstleistungen im Vergleich zum Gesamtumfang der im Vertrag vorgesehenen Dienstleistungen entspricht.",
  "end": "Ende der Widerrufsbelehrung",
  "form.title": "Muster-Widerrufsformular",
  "form.lead": "(Wenn Sie den Vertrag widerrufen wollen, dann füllen Sie bitte dieses Formular aus und senden Sie es zurück.)",
  "form.to": "An",
  "form.1": "Hiermit widerrufe(n) ich/wir (*) den von mir/uns (*) abgeschlossenen Vertrag über den Kauf der folgenden Waren (*)/die Erbringung der folgenden Dienstleistung (*)",
  "form.2": "Bestellt am (*)/erhalten am (*)",
  "form.3": "Name des/der Verbraucher(s)",
  "form.4": "Anschrift des/der Verbraucher(s)",
  "form.5": "Unterschrift des/der Verbraucher(s) (nur bei Mitteilung auf Papier)",
  "form.6": "Datum",
  "form.note": "(*) Unzutreffendes streichen.",
  "phone": "Telefon",
  "email": "E-Mail",
  "pending": "[Anbieterangaben werden ergänzt]",
  "action.withdraw": "Vertrag widerrufen",
  "action.cancel": "Verträge hier kündigen",
};

export const WITHDRAWAL_TEXT = { en, de } as const;
export type WithdrawalKey = keyof typeof en;
