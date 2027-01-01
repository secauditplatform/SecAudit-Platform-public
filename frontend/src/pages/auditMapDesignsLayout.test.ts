import { describe, expect, it } from "vitest";
import { gridCells, treemap, type TreeRect } from "./auditMapDesignsLayout";

const area = (rect: TreeRect) => rect.w * rect.h;

function overlaps(a: TreeRect, b: TreeRect): boolean {
  return a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
}

function inside(rect: TreeRect, box: TreeRect): boolean {
  return (
    rect.x >= box.x - 0.001 &&
    rect.y >= box.y - 0.001 &&
    rect.x + rect.w <= box.x + box.w + 0.001 &&
    rect.y + rect.h <= box.y + box.h + 0.001
  );
}

describe("treemap", () => {
  it("covers the group rect without overlaps", () => {
    const box: TreeRect = { x: 10, y: 20, w: 1000, h: 540 };
    const items = [6, 2, 2, 3, 1].map((value, order) => ({ value, order, payload: `g${order}` }));
    const cells = treemap(items, box);

    expect(cells).toHaveLength(items.length);
    expect(cells.reduce((sum, cell) => sum + area(cell.rect), 0)).toBeCloseTo(area(box), 4);
    for (const cell of cells) expect(inside(cell.rect, box)).toBe(true);
    for (let i = 0; i < cells.length; i += 1) {
      for (let j = i + 1; j < cells.length; j += 1) {
        expect(overlaps(cells[i].rect, cells[j].rect)).toBe(false);
      }
    }
  });

  it("keeps a single group at the full rect", () => {
    const box: TreeRect = { x: 0, y: 0, w: 300, h: 200 };
    const [cell] = treemap([{ value: 4, order: 0, payload: "only" }], box);
    expect(cell.rect).toEqual(box);
  });
});

describe("gridCells", () => {
  it("fills the group and stretches the last row", () => {
    const box: TreeRect = { x: 0, y: 0, w: 300, h: 200 };
    const cells = gridCells([1, 2, 3, 4, 5], box);

    expect(cells).toHaveLength(5);
    expect(cells.reduce((sum, cell) => sum + area(cell.rect), 0)).toBeCloseTo(area(box), 4);
    for (const cell of cells) expect(inside(cell.rect, box)).toBe(true);
    expect(cells[3].rect.w).toBeCloseTo(150, 4);
    expect(cells[4].rect.w).toBeCloseTo(150, 4);
    expect(cells[3].rect.h).toBeCloseTo(100, 4);
  });

  it("uses one row for two wide hosts", () => {
    const cells = gridCells([1, 2], { x: 0, y: 0, w: 300, h: 100 });
    expect(cells[0].rect).toEqual({ x: 0, y: 0, w: 150, h: 100 });
    expect(cells[1].rect).toEqual({ x: 150, y: 0, w: 150, h: 100 });
  });
});
