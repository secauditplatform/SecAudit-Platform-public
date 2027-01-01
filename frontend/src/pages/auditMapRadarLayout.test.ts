import { describe, expect, it } from "vitest";
import {
  RADAR_DETAIL_LIMIT,
  RADAR_H,
  RADAR_W,
  buildRadarClusters,
  isRadarAggregate,
  radarNodePoint,
} from "./auditMapRadarLayout";

describe("buildRadarClusters", () => {
  it("puts one subnet in the centre", () => {
    const [cluster] = buildRadarClusters([{ key: "net", count: 6 }]);
    expect(cluster.gx).toBe(RADAR_W / 2);
    expect(cluster.gy).toBe(RADAR_H / 2);
    expect(cluster.r).toBeGreaterThan(0);
  });

  it("keeps six subnet centres inside the field", () => {
    const groups = [3, 2, 6, 2, 2, 2].map((count, index) => ({ key: `net-${index}`, count }));
    const clusters = buildRadarClusters(groups);
    expect(clusters).toHaveLength(6);
    for (const cluster of clusters) {
      expect(cluster.gx).toBeGreaterThan(0);
      expect(cluster.gx).toBeLessThan(RADAR_W);
      expect(cluster.gy).toBeGreaterThan(0);
      expect(cluster.gy).toBeLessThan(RADAR_H);
    }
    expect(clusters[0].gx).toBeCloseTo(RADAR_W / 2, 4);
    expect(clusters[0].gy).toBeLessThan(RADAR_H / 2);
  });

  it("uses a circle for a long tail of groups", () => {
    const groups = Array.from({ length: 20 }, (_, index) => ({ key: `p-${index}`, count: 1 }));
    for (const cluster of buildRadarClusters(groups)) {
      expect(cluster.gx).toBeGreaterThanOrEqual(0);
      expect(cluster.gx).toBeLessThanOrEqual(RADAR_W);
      expect(cluster.gy).toBeGreaterThanOrEqual(0);
      expect(cluster.gy).toBeLessThanOrEqual(RADAR_H);
    }
  });

  it("spreads a handful of groups into a wide grid", () => {
    const clusters = buildRadarClusters([
      { key: "linux", count: 10 },
      { key: "windows", count: 4 },
      { key: "network", count: 3 },
    ]);
    expect(clusters[0].gx).toBeLessThan(RADAR_W / 2);
    expect(clusters[0].gy).toBeLessThan(RADAR_H / 2);
    expect(clusters[1].gx).toBeGreaterThan(RADAR_W / 2);
    expect(clusters[2].gy).toBeGreaterThan(RADAR_H / 2);
    expect(clusters[0].r).toBeGreaterThan(100);
  });

  it("places every host of a subnet on its ring", () => {
    const [cluster] = buildRadarClusters([{ key: "net", count: 8 }]);
    for (let index = 0; index < 8; index += 1) {
      const point = radarNodePoint(cluster, index);
      const distance = Math.hypot(point.x - cluster.gx, point.y - cluster.gy);
      expect(distance).toBeGreaterThan(cluster.r * 0.85);
      expect(distance).toBeLessThan(cluster.r * 1.05);
    }
  });
});

describe("isRadarAggregate", () => {
  it("keeps a small stand at blip level", () => {
    expect(isRadarAggregate([{ nodes: Array.from({ length: RADAR_DETAIL_LIMIT }) }])).toBe(false);
  });

  it("collapses several large subnets into clusters", () => {
    expect(
      isRadarAggregate([{ nodes: Array.from({ length: 40 }) }, { nodes: Array.from({ length: 40 }) }]),
    ).toBe(true);
  });

  it("never aggregates a single focused subnet", () => {
    expect(isRadarAggregate([{ nodes: Array.from({ length: RADAR_DETAIL_LIMIT + 20 }) }])).toBe(false);
  });

  it("collapses a long tail of profile groups", () => {
    const groups = Array.from({ length: 14 }, () => ({ nodes: [{}] }));
    expect(isRadarAggregate(groups)).toBe(true);
  });
});
