"""iperf3 evidence checks; throughput is measured, never promoted to a guarantee."""
import math


def client_argv(binary, *, peer, address, port, streams, seconds, protocol, udp_mbps, tcp_mbps=None):
    """The actual sending-client flags, also exercised by real loopback tests."""
    command=[str(binary),'-c',peer,'-B',address,'-4','-p',str(port),'-P',str(streams),
             '-t',str(seconds),'-J','--connect-timeout','5000']
    if protocol=='udp': command+=['-u','-b',str(udp_mbps)+'M','-l','1200']
    elif protocol=='tcp':
        command+=['--snd-timeout','15000']
        if tcp_mbps is not None:command+=['-b',str(tcp_mbps)+'M']
    else: raise ValueError('unsupported throughput protocol')
    return command


def number(value, label):
    if type(value) not in (int,float) or not math.isfinite(value) or value < 0:
        raise ValueError(label+' is missing or invalid')
    return value


def pair(client, server, *, client_ip, wan_ip, peer, port, protocol, streams, seconds):
    for label,raw in [('client',client),('server',server)]:
        if not isinstance(raw,dict) or raw.get('error'): raise ValueError(label+' iperf3 failed')
        start=raw.get('start',{});test=start.get('test_start',{})
        if (test.get('protocol') != protocol.upper() or test.get('num_streams') != streams
                or test.get('reverse') != 0 or test.get('omit') != 0 or test.get('duration') != seconds):
            raise ValueError(label+' test scope differs from requested traffic')
        connected=start.get('connected',[])
        if len(connected)!=streams or len({row.get('socket') for row in connected})!=streams:
            raise ValueError(label+' connection count is incomplete or duplicated')
        for row in connected:
            if label=='client': valid=row.get('local_host')==client_ip and row.get('remote_host')==peer and row.get('remote_port')==port
            else: valid=row.get('local_host')==peer and row.get('local_port')==port and row.get('remote_host')==wan_ip
            if not valid: raise ValueError(label+' traffic used a different client, peer or WAN')
    send=client.get('end',{}).get('sum_sent',{})
    # iperf3 3.16's UDP server legacy "sum" may contain zero bytes even
    # though sum_received has the actual receiver count. Read the directional
    # record for both protocols; never substitute the sender's claimed rate.
    receive=server.get('end',{}).get('sum_received',{})
    result={'protocol':protocol,'streams':streams,'clientIp':client_ip,'wanIp':wan_ip,
            'sentBytes':number(send.get('bytes'),'sent bytes'),
            'receivedBytes':number(receive.get('bytes'),'received bytes'),
            'receivedBitsPerSecond':number(receive.get('bits_per_second'),'received bitrate'),
            'receivedSeconds':number(receive.get('seconds'),'received interval'),
            'clientCpu':client.get('end',{}).get('cpu_utilization_percent'),
            'serverCpu':server.get('end',{}).get('cpu_utilization_percent')}
    if result['sentBytes']<=0 or result['receivedBytes']<=0 or result['receivedSeconds']<seconds*.9:
        raise ValueError('throughput interval is empty or too short')
    # No bps floor: retain poor performance or UDP loss rather than hiding it.
    if protocol=='udp':
        result.update(lostPackets=number(receive.get('lost_packets'),'UDP loss'),
                      packets=number(receive.get('packets'),'UDP packets'),
                      lossPercent=number(receive.get('lost_percent'),'UDP loss percent'))
    else: result['retransmits']=number(send.get('retransmits'),'TCP retransmits')
    return result


def aggregate(rows, wall_seconds):
    if not rows or number(wall_seconds,'round elapsed')<=0: raise ValueError('empty throughput round')
    if len({row['clientIp'] for row in rows}) != len(rows): raise ValueError('duplicate measured client')
    total=sum(row['receivedBytes'] for row in rows)
    return {'clients':len(rows),'streams':sum(row['streams'] for row in rows),'receivedBytes':total,
            'sumReceiverBitsPerSecond':sum(row['receivedBitsPerSecond'] for row in rows),
            'roundGoodputBitsPerSecond':8*total/wall_seconds,
            'roundElapsedSeconds':wall_seconds,
            'meaning':'sumReceiverBitsPerSecond sums separate intervals; roundGoodput includes start/finish skew and wait overhead'}


def cpu_load(before, after):
    def counters(text):
        words=text.splitlines()[0].split()
        if words[0]!='cpu' or len(words)<9:raise ValueError('CPU counters unread')
        return [int(word) for word in words[1:9]]
    delta=[b-a for a,b in zip(counters(before),counters(after))]
    if min(delta)<0 or sum(delta)<=0:raise ValueError('CPU counters reset or empty interval')
    return {'percentBusyOfAllCpus':100*(sum(delta)-delta[3]-delta[4])/sum(delta),
            'percentSoftirqOfAllCpus':100*delta[6]/sum(delta),
            'percentStealOfAllCpus':100*delta[7]/sum(delta),
            'scope':'whole round including measurement/control overhead; not instantaneous peak'}
