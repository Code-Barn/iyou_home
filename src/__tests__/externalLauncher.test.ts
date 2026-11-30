import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { getChatAppUrl } from "../lib/externalLauncher";

describe("externalLauncher - getChatAppUrl", () => {
  beforeEach(() => {
    localStorage.clear();
  });

  afterEach(() => {
    localStorage.clear();
  });

  it("defaults to canonical https://chat.iyou.me without peerId", () => {
    expect(getChatAppUrl()).toBe("https://chat.iyou.me");
  });

  it("encodes peer parameter correctly", () => {
    expect(getChatAppUrl("alice")).toBe("https://chat.iyou.me?peer=alice");
    expect(getChatAppUrl("did:key:z6MkuTest123")).toBe(
      "https://chat.iyou.me?peer=did%3Akey%3Az6MkuTest123"
    );
  });

  it("ignores empty or whitespace peerId", () => {
    expect(getChatAppUrl("")).toBe("https://chat.iyou.me");
    expect(getChatAppUrl("   ")).toBe("https://chat.iyou.me");
  });

  it("respects developer override via localStorage.getItem('iyou_chat_url')", () => {
    localStorage.setItem("iyou_chat_url", "http://127.0.0.1:8017");
    expect(getChatAppUrl()).toBe("http://127.0.0.1:8017");
    expect(getChatAppUrl("bob")).toBe("http://127.0.0.1:8017?peer=bob");

    localStorage.setItem("iyou_chat_url", "https://custom-chat.internal");
    expect(getChatAppUrl("carol")).toBe("https://custom-chat.internal?peer=carol");
  });

  it("falls back to default if iyou_chat_url in localStorage is empty whitespace", () => {
    localStorage.setItem("iyou_chat_url", "   ");
    expect(getChatAppUrl()).toBe("https://chat.iyou.me");
  });
});
