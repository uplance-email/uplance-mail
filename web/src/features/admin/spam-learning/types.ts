// Types of the learning spam filter API (/api/admin/inbound/bayes*).

export type BayesSettings = {
  enabled: boolean;
  learn: boolean;
  weight: number;
  minSpam: number;
  minHam: number;
};

export type BayesModel = {
  userId: number; // 0 = global
  email?: string;
  spam: number;
  ham: number;
  tokens: number;
  ready: boolean;
  updatedAt?: string;
};

export type BayesAccuracy = {
  days: number;
  classified: number;
  spam: number;
  ham: number;
  unsure: number;
  falsePositives: number;
  falseNegatives: number;
  unsureResolved: number;
  learnedSpam: number;
  learnedHam: number;
  accuracy: number | null;
};

export type BayesStatus = {
  settings: BayesSettings;
  global: BayesModel;
  users: BayesModel[];
  userModels: number;
  accuracy: BayesAccuracy;
  queue: number;
  bootstrapped?: string;
};

export type BayesResetScope = "global" | "user" | "all";
