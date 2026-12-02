// Backups: mirrors internal/backup/api.go.

export type BackupRun = {
  id: number;
  trigger: "schedule" | "admin" | "cli";
  actor: string;
  status: "running" | "ok" | "failed";
  startedAt: string;
  finishedAt: string | null;
  key: string;
  archiveSha256?: string; // of the uploaded archive: "backup restore -sha256" checks it
  bytes: number;     // encrypted archive size
  rawBytes: number;  // file bytes before compression
  objects: number;   // files in the archive
  blobs: number;
  pruned: number;
  error: string;
  warning: string;
};

export type BackupEnvVar = { name: string; required: boolean; set: boolean; default: string; help: string };

export type BackupConfig = {
  endpoint: string;
  bucket: string;
  region: string;
  pathStyle: boolean;
  prefix: string;
  accessKeySet: boolean;
  secretKeySet: boolean;
  encryption: "age" | "passphrase" | "";
  recipients: string[];
  schedule: string; // HH:MM server time, or "off"
  timeZone: string;
  keepDaily: number;
  keepWeekly: number;
  keepMonthly: number;
  host: string;
};

export type BackupStatus = {
  configured: boolean;
  missing: string[];
  problems: string[];
  unavailable: string;
  envVars: BackupEnvVar[];
  config: BackupConfig;
  running: BackupRun | null;
  nextRun: string | null;
  lastSuccess: string | null;
  runs: BackupRun[];
};

export type RemoteArchive = {
  key: string;
  host: string;
  createdAt: string;
  size: number;
  hasManifest: boolean;
  manifestKey: string;
  lastModified: string;
};

export type RemoteList = { items: RemoteArchive[]; totalBytes: number };
