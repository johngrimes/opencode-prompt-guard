export interface PromptGuardOptions {
  threshold?: number;
  showConfidence?: boolean;
  allowList?: string[];
  hfToken?: string;
}

export interface ScanResult {
  label: "BENIGN" | "MALICIOUS";
  score: number;
}
