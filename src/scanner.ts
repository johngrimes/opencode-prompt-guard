import {
  pipeline,
  AutoTokenizer,
  type PreTrainedTokenizer,
} from "@huggingface/transformers";

import type { ScanResult } from "./types.js";

const MAX_TOKENS = 512;
const OVERLAP = 51; // Approximately 10% overlap to prevent boundary attacks.
const STEP = MAX_TOKENS - OVERLAP; // 461
// Use the ONNX-converted model since the original only provides safetensors.
const MODEL_ID = "gravitee-io/Llama-Prompt-Guard-2-22M-onnx";

let classifier: ((texts: string | string[]) => Promise<unknown>) | undefined;
let tokenizer: PreTrainedTokenizer | undefined;

/**
 * Reset the cached classifier and tokenizer.
 * Intended for test use only.
 */
export function __resetCache(): void {
  classifier = undefined;
  tokenizer = undefined;
}

/**
 * Lazily initialise the text-classification pipeline and tokenizer.
 * @param {string} [hfToken] Optional Hugging Face access token.
 * @returns {Promise<void>} A promise that resolves when initialisation is complete.
 */
async function init(hfToken?: string): Promise<void> {
  // The @huggingface/transformers library reads authentication tokens from
  // process.env.HF_TOKEN or process.env.HF_ACCESS_TOKEN. It does not accept
  // a token option in pipeline() or from_pretrained(). We temporarily set the
  // environment variable so the library can download gated models.
  const previousToken = process.env.HF_TOKEN;
  if (hfToken) {
    process.env.HF_TOKEN = hfToken;
  }

  try {
    classifier ??= await pipeline("text-classification", MODEL_ID, {
      subfolder: "",
      model_file_name: "model",
    });
    tokenizer ??= await AutoTokenizer.from_pretrained(MODEL_ID, {
      subfolder: "",
    } as Record<string, unknown>);
  } finally {
    if (hfToken) {
      if (previousToken === undefined) {
        delete process.env.HF_TOKEN;
      } else {
        process.env.HF_TOKEN = previousToken;
      }
    }
  }
}

/**
 * Scan text for malicious content using Prompt Guard 2.
 * Handles arbitrary-length text by splitting into overlapping chunks
 * and returning the maximum malicious score across all chunks.
 * @param {string} text The text to scan.
 * @param {string} [hfToken] Optional Hugging Face access token.
 * @returns {Promise<ScanResult>} The scan result with label and confidence score.
 */
export async function scan(
  text: string,
  hfToken?: string,
): Promise<ScanResult> {
  await init(hfToken);

  if (tokenizer === undefined || classifier === undefined) {
    throw new Error("Failed to initialise scanner.");
  }

  // Tokenise the full text without truncation to get the raw token count.
  // eslint-disable-next-line @typescript-eslint/await-thenable
  const encoded = await tokenizer(text, {
    truncation: false,
    return_tensor: false,
  });
  const inputIds = encoded.input_ids;

  if (inputIds.length <= MAX_TOKENS) {
    // Short text - classify directly.
    const result = (await classifier(text)) as {
      label: string;
      score: number;
    }[];
    return result[0] as ScanResult;
  }

  // Long text - split into overlapping chunks to prevent boundary attacks.
  // With ~10% overlap (51 tokens), any attack of 51 tokens or fewer is fully
  // contained in at least one chunk. Longer attacks may be split, but the
  // danger zone is narrow (9 token positions) and partial context usually
  // retains enough signal for detection.
  const chunks: string[] = [];
  for (let index = 0; index < inputIds.length; index += STEP) {
    const chunkIds = inputIds.slice(index, index + MAX_TOKENS);
    const chunkText = tokenizer.decode(chunkIds, {
      skip_special_tokens: true,
    });
    chunks.push(chunkText);

    // Stop if the remaining tokens fit within a single chunk.
    if (index + MAX_TOKENS >= inputIds.length) break;
  }

  // Classify all chunks and take the maximum malicious score.
  // A single malicious chunk is sufficient to flag the entire text.
  const results = (await classifier(chunks)) as {
    label: string;
    score: number;
  }[];
  let maxScore = 0;
  let isMalicious = false;

  for (const classification of results) {
    if (
      classification.label === "MALICIOUS" &&
      classification.score > maxScore
    ) {
      maxScore = classification.score;
      isMalicious = true;
    }
  }

  return {
    label: isMalicious ? "MALICIOUS" : "BENIGN",
    score: isMalicious ? maxScore : 1 - maxScore,
  };
}
