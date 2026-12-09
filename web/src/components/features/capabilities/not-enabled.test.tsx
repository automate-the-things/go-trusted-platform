import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { NotEnabled } from "./not-enabled";

// #2033 outcome 4: a page whose read operation is off shows a "not enabled on
// this server" state with the server's reason instead of an error.

describe("NotEnabled", () => {
  afterEach(() => {
    cleanup();
  });

  it("shows the subject, the words 'not enabled on this server' and the reason", () => {
    render(<NotEnabled testId="devices-not-enabled" title="Device management" reason="not-configured: devices" />);

    const card = screen.getByTestId("devices-not-enabled");
    expect(card.textContent).toContain("Device management is not enabled on this server");
    expect(card.textContent).toContain("not-configured: devices");
  });

  it("renders no reason line when the reason is empty", () => {
    render(<NotEnabled testId="x-not-enabled" title="X" />);

    const card = screen.getByTestId("x-not-enabled");
    expect(card.textContent).toBe("X is not enabled on this server");
    expect(card.querySelector("p")).toBeNull();
  });
});
