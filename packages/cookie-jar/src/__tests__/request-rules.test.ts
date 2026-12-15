import { expect, it } from "vitest";
import { decideRequest } from "../runner.js";

it("keeps read access limited to ordinary reads and GraphQL queries on the exact site endpoint", () => {
  const check = (method: string, url: string, query: string) => decideRequest({
    method, url, isNavigation: false, isTopLevelFrame: false, postData: JSON.stringify({ query }),
  }, { site: "example.test", recipe: null, access: "read" });
  const endpoint = "https://example.test/graphql";
  const read = "query Viewer { viewer { login } }";
  expect(check("POST", endpoint, read)).toBeNull();
  expect(check("POST", endpoint, "# query with fragments\nquery { ...ViewerFields } fragment ViewerFields on Query { viewer { login } }")).toBeNull();
  expect(check("POST", endpoint, "fragment Alone on Query { viewer { login } }")).toBe("out_of_scope");
  expect(check("POST", endpoint, read + " mutation Change { change }")).toBe("out_of_scope");
  expect(check("POST", endpoint, "query { broken")).toBe("out_of_scope");
  for (const verb of ["DELETE", "PATCH", "PUT"]) expect(check(verb, endpoint, read)).toBe("out_of_scope");
  expect(check("POST", "https://example.test/save", read)).toBe("out_of_scope");
  expect(check("POST", endpoint, " ")).toBe("out_of_scope");
  expect(check("POST", endpoint, "mutation { change }")).toBe("out_of_scope");
});
