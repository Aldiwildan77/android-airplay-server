package io.github.jqssun.airplay

import io.github.jqssun.airplay.LocalNetwork.Link
import io.github.jqssun.airplay.LocalNetwork.Subnet
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Test

class LocalNetworkTest {

    private fun ip(text: String) = InetAddress.getByName(text)

    private val links = listOf(
        Link("wlan0", listOf(Subnet(ip("192.168.1.50"), 24), Subnet(ip("fe80::1"), 64), Subnet(ip("2001:db8:1:2::58"), 64))),
        Link("tun0", listOf(Subnet(ip("100.101.102.103"), 32), Subnet(ip("fd7a:115c:a1e0::1"), 128))), // Tailscale
        Link("tun1", listOf(Subnet(ip("10.6.0.5"), 32))), // WireGuard
    )

    private fun check(expected: Boolean, local: String, remote: String, vpn: Boolean = true, routed: Boolean = false) =
        assertEquals("$remote to $local", expected, LocalNetwork.admits(ip(local), ip(remote), links, vpn, routed))

    @Test fun sameNetworkIsAdmitted() {
        check(true, "192.168.1.50", "192.168.1.20")
        check(true, "fe80::1", "fe80::abcd")
        check(true, "2001:db8:1:2::58", "2001:db8:1:2::99")
    }

    @Test fun vpnPeersAreAdmitted() {
        check(true, "100.101.102.103", "100.64.0.7")
        check(true, "100.101.102.103", "100.127.255.254")
        check(true, "fd7a:115c:a1e0::1", "fd7a:115c:a1e0::2")
        check(true, "10.6.0.5", "10.6.0.2")
    }

    @Test fun internetIsRefused() {
        check(false, "192.168.1.50", "203.0.113.9")
        check(false, "2001:db8:1:2::58", "2001:db8:9:9::1")
        check(false, "100.101.102.103", "203.0.113.9")
        check(false, "100.101.102.103", "100.128.0.1")
    }

    @Test fun otherNetworksAreRefused() {
        check(false, "192.168.1.50", "192.168.2.20")
        check(false, "192.168.1.50", "10.6.0.2")
        // a VPN address is only trusted when it comes in through the VPN
        check(false, "192.168.1.50", "100.64.0.7")
    }

    @Test fun vpnCanBeSwitchedOff() {
        check(false, "100.101.102.103", "100.64.0.7", vpn = false)
        check(false, "10.6.0.5", "10.6.0.2", vpn = false, routed = true)
        check(true, "192.168.1.50", "192.168.1.20", vpn = false)
    }

    @Test fun otherPrivateNetworksCanBeAllowed() {
        check(true, "192.168.1.50", "10.6.0.2", routed = true)
        check(true, "192.168.1.50", "192.168.2.20", routed = true)
        check(false, "192.168.1.50", "203.0.113.9", routed = true)
        check(false, "2001:db8:1:2::58", "2001:db8:9:9::1", routed = true)
    }

    @Test fun unknownLocalAddressIsRefused() = check(false, "192.168.7.7", "192.168.7.8")
}
