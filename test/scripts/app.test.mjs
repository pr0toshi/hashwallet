import test from "node:test";
import assert from "node:assert/strict";
import { createAppServer } from "../../app/server.mjs";

test("app server serves UI, vendor SDK/ethers, and compiled artifact", async () => {
  const server = createAppServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    for (const [pathname, expectedType] of [
      ["/", "text/html"],
      ["/app.js", "application/javascript"],
      ["/styles.css", "text/css"],
      ["/vendor/hashChain.mjs", "application/javascript"],
      ["/vendor/ethers.mjs", "application/javascript"],
      ["/artifact", "application/json"],
      ["/health", "application/json"],
    ]) {
      const res = await fetch(`${base}${pathname}`);
      assert.equal(res.status, 200, `GET ${pathname} failed`);
      assert.ok(res.headers.get("content-type")?.includes(expectedType), `unexpected content-type for ${pathname}`);
    }

    const notFound = await fetch(`${base}/missing`);
    assert.equal(notFound.status, 404);

    const methodNotAllowed = await fetch(`${base}/`, { method: "POST" });
    assert.equal(methodNotAllowed.status, 405);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
