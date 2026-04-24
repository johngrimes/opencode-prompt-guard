import { describe, it, expect, beforeEach, mock } from "bun:test";

// Mock the transformers module before importing scanner.
const pipelineMock = mock(() => Promise.resolve(classifierMock));
const fromPretrainedMock = mock(() => Promise.resolve(tokenizerMock));

const classifierMock = Object.assign(
  mock((texts: string | string[]) => {
    const inputs = Array.isArray(texts) ? texts : [texts];
    const results = inputs.map(() => ({ label: "BENIGN", score: 0.99 }));
    // The real pipeline returns a flat array for both single and batch inputs.
    return Promise.resolve(results);
  }) as ReturnType<typeof mock>,
  {
    dispose: mock(() => Promise.resolve()),
  },
);

const tokenizerMock = Object.assign(
  mock((text: string, _options?: Record<string, unknown>) => {
    const tokens = text.split(/\s+/).filter(Boolean);
    return Promise.resolve({
      input_ids: tokens.map((_, index) => index + 100),
      attention_mask: tokens.map(() => 1),
    });
  }),
  {
    decode: mock((tokenIds: number[], _options?: Record<string, unknown>) => {
      return tokenIds.map((id) => `tok${String(id)}`).join(" ");
    }),
  },
);

mock.module("@huggingface/transformers", () => ({
  pipeline: pipelineMock,
  AutoTokenizer: {
    from_pretrained: fromPretrainedMock,
  },
}));

// Import scanner after mocking.
const { scan, __resetCache } = await import("../src/scanner.js");

describe("scanner", () => {
  beforeEach(() => {
    __resetCache();
    pipelineMock.mockClear();
    fromPretrainedMock.mockClear();
    classifierMock.mockClear();
    tokenizerMock.mockClear();
    tokenizerMock.decode.mockClear();
  });

  it("initialises classifier and tokenizer on first call", async () => {
    const result = await scan("hello world");
    expect(pipelineMock).toHaveBeenCalledTimes(1);
    expect(fromPretrainedMock).toHaveBeenCalledTimes(1);
    expect(result.label).toBe("BENIGN");
  });

  it("reuses cached classifier and tokenizer on subsequent calls", async () => {
    await scan("hello world");
    await scan("goodbye world");
    expect(pipelineMock).toHaveBeenCalledTimes(1);
    expect(fromPretrainedMock).toHaveBeenCalledTimes(1);
  });

  it("sets HF_TOKEN environment variable when hfToken is provided", async () => {
    delete process.env.HF_TOKEN;

    try {
      await scan("test", "hf_test_token");
      // After scan completes, the env var should be restored to undefined.
      expect(process.env.HF_TOKEN).toBeUndefined();
    } finally {
      delete process.env.HF_TOKEN;
    }
  });

  it("classifies short text directly", async () => {
    const result = await scan("short text");
    expect(classifierMock).toHaveBeenCalledTimes(1);
    expect(Array.isArray(classifierMock.mock.calls[0][0])).toBe(false);
    expect(result.label).toBe("BENIGN");
  });

  it("splits long text into overlapping chunks", async () => {
    // Create text that tokenises to more than 512 tokens.
    // With our mock, each word is one token.
    const words = Array.from(
      { length: 600 },
      (_, index) => `word${String(index)}`,
    );
    const longText = words.join(" ");

    await scan(longText);

    // With 600 tokens and a step of 461, we expect 2 chunks.
    expect(classifierMock).toHaveBeenCalledTimes(1);
    const passedTexts = classifierMock.mock.calls[0][0] as string[];
    expect(passedTexts.length).toBe(2);
  });

  it("returns maximum malicious score across chunks", async () => {
    const words = Array.from(
      { length: 600 },
      (_, index) => `word${String(index)}`,
    );
    const longText = words.join(" ");

    // Override classifier to return different results for each chunk.
    // The real pipeline returns a flat array for batch inputs.
    classifierMock.mockImplementation((texts: string | string[]) => {
      const inputs = Array.isArray(texts) ? texts : [texts];
      const results = inputs.map((_, index) => ({
        label: index === 1 ? "MALICIOUS" : "BENIGN",
        score: index === 1 ? 0.95 : 0.1,
      }));
      return Promise.resolve(results) as Promise<
        { label: string; score: number }[]
      >;
    });

    const result = await scan(longText);
    expect(result.label).toBe("MALICIOUS");
    expect(result.score).toBe(0.95);
  });

  it("returns benign when all chunks are benign", async () => {
    const words = Array.from(
      { length: 600 },
      (_, index) => `word${String(index)}`,
    );
    const longText = words.join(" ");

    classifierMock.mockImplementation((texts: string | string[]) => {
      const inputs = Array.isArray(texts) ? texts : [texts];
      const results = inputs.map(() => ({ label: "BENIGN", score: 0.99 }));
      return Promise.resolve(Array.isArray(texts) ? results : results[0]);
    });

    const result = await scan(longText);
    expect(result.label).toBe("BENIGN");
    expect(result.score).toBe(1);
  });

  it("handles single chunk at boundary exactly", async () => {
    // Exactly 512 tokens should not be chunked.
    const words = Array.from(
      { length: 512 },
      (_, index) => `word${String(index)}`,
    );
    const text = words.join(" ");

    await scan(text);
    expect(classifierMock).toHaveBeenCalledTimes(1);
    const passed = classifierMock.mock.calls[0][0];
    expect(Array.isArray(passed)).toBe(false);
  });
});
