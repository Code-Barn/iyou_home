/*
 * Copyright (C) 2026 David Byers dba Byers Brands
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

import { render, screen, fireEvent } from "@testing-library/react";
import { describe, it, expect } from "vitest";
import InfoTooltip from "../components/ui/InfoTooltip";

describe("InfoTooltip Component", () => {
  it("opens on click, renders accessible tooltip text, and closes on Escape", () => {
    render(
      <div>
        <span>Anti-Coercion Unlock Mode</span>
        <InfoTooltip
          label="Anti-Coercion Unlock Mode"
          content="PIN / Passphrase blocks forced biometric unlocks under coercion."
        />
      </div>
    );

    const trigger = screen.getByRole("button", { name: /Help: Anti-Coercion Unlock Mode/i });
    expect(trigger).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();

    // Open via click
    fireEvent.click(trigger);
    expect(trigger).toHaveAttribute("aria-expanded", "true");
    const tooltip = screen.getByRole("tooltip");
    expect(tooltip).toHaveTextContent(
      "PIN / Passphrase blocks forced biometric unlocks under coercion."
    );

    // Close via Escape
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
    expect(trigger).toHaveAttribute("aria-expanded", "false");
  });

  it("opens on hover and closes when clicking outside", () => {
    render(
      <div>
        <button type="button" data-testid="outside-el">
          Outside Element
        </button>
        <InfoTooltip
          label="Signing Grace Window"
          content="Controls how long Port 9001 signing stays authorized after unlock."
        />
      </div>
    );

    const trigger = screen.getByRole("button", { name: /Help: Signing Grace Window/i });
    const wrapper = trigger.parentElement!;

    // Hover opens tooltip
    fireEvent.mouseEnter(wrapper);
    expect(screen.getByRole("tooltip")).toHaveTextContent(
      "Controls how long Port 9001 signing stays authorized after unlock."
    );

    // Mouse leave closes hover-only tooltip
    fireEvent.mouseLeave(wrapper);
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();

    // Pin via click, then dismiss by clicking outside
    fireEvent.click(trigger);
    expect(screen.getByRole("tooltip")).toBeInTheDocument();
    fireEvent.mouseDown(screen.getByTestId("outside-el"));
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
  });
});
