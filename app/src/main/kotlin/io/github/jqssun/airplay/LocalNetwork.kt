package io.github.jqssun.airplay

import java.net.InetAddress
import java.net.NetworkInterface

/**
 * Who may connect at all: devices on the same network, those that come in through a VPN such as Tailscale
 * or WireGuard, and, if allowed, those on private networks behind a router. The internet never may.
 */
object LocalNetwork {

    class Subnet(val address: InetAddress, val prefix: Int)
    class Link(val name: String, val subnets: List<Subnet>)

    private val VPN_NAMES = listOf("tun", "wg", "tailscale")

    fun admits(local: ByteArray, remote: ByteArray, vpn: Boolean, routed: Boolean): Boolean = runCatching {
        val sender = InetAddress.getByAddress(remote)
        // the video player reads its playlists from this app
        sender.isLoopbackAddress || admits(InetAddress.getByAddress(local), sender, _links(), vpn, routed)
    }.getOrDefault(false)

    /** [local] is the address of this device that the [remote] one connected to. */
    fun admits(
        local: InetAddress, remote: InetAddress, links: List<Link>, vpn: Boolean, routed: Boolean
    ): Boolean {
        val link = links.find { l -> l.subnets.any { it.address.address.contentEquals(local.address) } } ?: return false
        // a VPN app can also carry internet traffic, so its peers must have private addresses
        if (_isVpn(link)) return vpn && _isPrivate(remote)
        return link.subnets.any { _contains(it, remote) } || (routed && _isPrivate(remote))
    }

    private fun _links() = NetworkInterface.getNetworkInterfaces().toList().map { nif ->
        Link(nif.name, nif.interfaceAddresses.map { Subnet(it.address, it.networkPrefixLength.toInt()) })
    }

    private fun _isVpn(link: Link) = VPN_NAMES.any { link.name.startsWith(it) }

    private fun _contains(subnet: Subnet, remote: InetAddress) =
        subnet.prefix > 0 && _samePrefix(subnet.address.address, remote.address, subnet.prefix)

    private fun _isPrivate(address: InetAddress): Boolean {
        val b = address.address
        return address.isSiteLocalAddress || address.isLinkLocalAddress ||
            (b.size == 4 && _samePrefix(b, byteArrayOf(100, 64, 0, 0), 10)) || // Tailscale
            (b.size == 16 && (b[0].toInt() and 0xFE) == 0xFC)
    }

    private fun _samePrefix(a: ByteArray, b: ByteArray, bits: Int): Boolean {
        if (a.size != b.size || bits > a.size * 8) return false
        return (0 until bits).all { i ->
            val mask = 0x80 shr (i % 8)
            (a[i / 8].toInt() and mask) == (b[i / 8].toInt() and mask)
        }
    }
}
