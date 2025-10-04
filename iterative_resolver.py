from dnslib import DNSRecord, DNSHeader, DNSBuffer, DNSQuestion, RR, QTYPE, RCODE
from socket import socket, SOCK_DGRAM, AF_INET


ROOT_SERVER = "199.7.83.42"  # Hard coded ICANN Root Server
DNS_PORT = 53  # DNS port


def get_dns_record(udp_socket, domain: str, parent_server: str, record_type):
    """
    This function preforms an DNS query from a given domain name and record type.

    :param udp_socket: A upd socket to send and receive packets.
    :param domain: The domain name for the query.
    :param parent_server: IP address of the server the query is sent to.
    :param record_type: Type of DNS record being queried.
    :return: A list of authoritative servers, IP addresses from the Additional section, record types, and CNAME aliases
    """
    q = DNSRecord.question(domain, qtype=record_type)  # Building query packet
    q.header.rd = 0  # Recursion Desired?  NO
    udp_socket.sendto(q.pack(), (parent_server, DNS_PORT))
    pkt, _ = udp_socket.recvfrom(8192)  # Where response is being received from
    buff = DNSBuffer(pkt)
    ans = []  # Empty list for type found in answer to be stored
    authr = []  # Empty list for name server found in authority to be stored
    add = []  # Empty list for ip found in additional of name server from authority to be stored
    ip = None  # Initializing ip variable when a type response gives final ip
    alias = None  # If an alais is found

    header = DNSHeader.parse(buff)
    if q.header.id != header.id:   # Returning error messages if query is bad
        return "Unmatched transaction"
    if header.rcode != RCODE.NOERROR:
        return "Query failed: Domain does not exist"

    # Parse the question section #2
    for k in range(header.q):
        q = DNSQuestion.parse(buff)

    # Parse the answer section #3
    for k in range(header.a):
        a = RR.parse(buff)
        ans.append(a.rtype)  # Adding record type to list
        if a.rtype == QTYPE.A:  # If record type is A type then adding the IP address to the list
            ip = str(a.rdata)
        if a.rtype == QTYPE.CNAME:  # If record type is CNAME adding the alias to the list
            alias = str(a.rdata)

    # Parse the authority section #4
    for k in range(header.auth):
        auth = RR.parse(buff)
        authr.append(str(auth.rdata))  # Adding the authoritative servers as a string to the list

    # Parse the additional section #5
    for k in range(header.ar):
        adr = RR.parse(buff)
        add.append(adr.rdata)   # Adding the IP addresses of the servers to the list

    return [authr, add, ans, ip, alias]


if __name__ == '__main__':
    sock = socket(AF_INET, SOCK_DGRAM)  # Creating the socket
    sock.settimeout(2)  # Setting a timeout if query is taking too long
    cache = {  # Initializing the cache
        "tld": [],
        "authoritative": [],
        "ip": [],
        "alias": []
    }
    while True:
        domain_name = input("Enter a domain name or .exit > ")  # Having user type domain to resolve

        if domain_name == '.exit':  # Stopping resolution
            break

        if domain_name == '.list':  # Printing the cache
            print(cache)
            continue

        if domain_name == '.clear':  # Emptying the cache
            empty_cache = cache.clear
            print(empty_cache)
            continue

        if domain_name == '.remove ':  # Deleting an entry from the cache
            n = domain_name.split('')[1]
            if n in cache:
                remove_n = cache.pop(n)
                break
            else:
                print(f"{n} is not a valid copy number")
                break

        domain_sub_str = domain_name.split('.')   # Breaking up user string to use when calling get_dns_record
        tld_sub_str = domain_sub_str[-1]  # Breaking up string to use in query for TLD servers
        auth_sub_str = str(domain_sub_str[-2:])  # Breaking up string to use in query for Authoritative servers
        og_domain_name = ".".join(domain_sub_str)  # Joining string back together for the end of the resolution

        if tld_sub_str in cache["tld"]:  # Checking if TLD servers are in the cache and running query if not
            print(f"TLD servers consulted from Cache: {cache["tld"][tld_sub_str]}")
        else:
            record = get_dns_record(sock, tld_sub_str, ROOT_SERVER, "NS")
            cache["tld"].append((record[1]))  # Adding results to cache
            print(f"TLD servers consulted from Root Server:{record[0]}")

        if auth_sub_str in cache["authoritative"]:  # Checking if authoritative servers are in the cache and
            # running query if not
            print(f"Authoritative servers consulted from Cache: {cache["authoritative"][auth_sub_str]}")
        else:
            next_record = get_dns_record(sock, auth_sub_str, str(record[1]), str(record[2]))
            cache["authoritative"].append((next_record[0], next_record[1]))
            print(f"Auth servers consulted from TLD server:{next_record[0]}")

        if og_domain_name in cache["ip"]:  # Checking if IP is in cache and running query if not
            print(f"IP address from Cache:{cache['ip'][og_domain_name]}")
        else:
            final_record = get_dns_record(sock, og_domain_name, next_record[1], next_record[2])
            if final_record[3] != QTYPE.CNAME:  # If it is A type then saving IP for resolution and adding to cache
                cache["ip"] = final_record[3]
                print(f"IP address from Auth server:{final_record[3]}")
            elif final_record[3] == QTYPE.CNAME:  # If it is CNAME type then having user start over
                # with alais as domain name
                print(f"Enter {final_record[4]}")
                break
            break

    sock.close()



