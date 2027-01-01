import { describe, expect, it } from "vitest";
import { detectTargetType, findIpv6Prefix, isAllowedIpv6Prefix } from "./scanTargets";

describe("scan targets", () => {
  it("accepts one IPv6 address and a hostname", () => {
    expect(detectTargetType("2001:db8::1")).toBe("ip");
    expect(detectTargetType("host.example")).toBe("hostname");
    expect(detectTargetType("10.0.0.0/24")).toBe("cidr");
  });

  it("accepts tight IPv6 prefixes as CIDR", () => {
    expect(isAllowedIpv6Prefix("2001:db8::/120")).toBe(true);
    expect(detectTargetType("2001:db8::/120")).toBe("cidr");
    expect(detectTargetType("2001:db8::1/128")).toBe("cidr");
    expect(findIpv6Prefix(["10.0.0.1", "2001:db8::/120"])).toBeNull();
  });

  it("rejects a wide IPv6 prefix before a scan starts", () => {
    expect(detectTargetType("2001:db8::/64")).toBe("ipv6prefix");
    expect(findIpv6Prefix(["10.0.0.1", "2001:db8::/64"])).toBe("2001:db8::/64");
    expect(findIpv6Prefix(["2001:db8::1"])).toBeNull();
  });
});
