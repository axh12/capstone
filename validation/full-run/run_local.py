import json, socket, struct, threading
from pathlib import Path
from orchestrator import IntegrationOrchestrator
from modbus_gateway import ModbusGateway, receive_frame
from mock_scada import MockScadaServer
from deploy_snort_rules_ssh import configure_deployment

out=Path('validation/full-run')
pipeline=IntegrationOrchestrator(detector_model_path='validation/native-tail/detector_candidate.pkl', firewall_enabled=False, snort_rules_path=str(out/'generated.rules'), snort_blocking=True)
status=configure_deployment(pipeline,'pfsense-deployment.json')
def request(address, register, value, function=6):
    frame=struct.pack('>HHHBBHH',1,0,6,1,function,register,value)
    with socket.create_connection(address,timeout=5) as connection:
        connection.settimeout(5); connection.sendall(frame); return receive_frame(connection).hex()
with MockScadaServer(('127.0.0.1',0)) as scada:
    st=threading.Thread(target=scada.serve_forever,daemon=True);st.start()
    with ModbusGateway(('127.0.0.1',0),scada.server_address,pipeline,telemetry_file=out/'local-telemetry.jsonl') as gateway:
        gt=threading.Thread(target=gateway.serve_forever,daemon=True);gt.start()
        try:
            normal=request(gateway.server_address,30,1)
            assert pipeline.decision_history[-1]['decision']=='ALLOW'
            normal_scada=request(scada.server_address,30,1,3)
            assert normal_scada.endswith('03020001')
            anomaly=request(gateway.server_address,23,1)
            assert pipeline.decision_history[-1]['decision']=='BLOCK'
            assert pipeline.enforcement_history[-1]['applied']
            assert 'register 23 value 1' in (out/'generated.rules').read_text()
            blocked_scada=request(scada.server_address,23,1,3)
            assert blocked_scada.endswith('03020000')
            request(gateway.server_address,30,1)
            assert pipeline.decision_history[-1]['decision']=='ALLOW'
            report={'normal_after_anomaly_allowed':True,'pfsense':status,'normal_forwarded':True,'novelty_blocked':True,'blocked_write_not_forwarded':True,'deployment':pipeline.enforcement_history[-1],'detection':pipeline.detection_history[-1].to_dict(),'scope':'Requests used loopback; WAN packet dropping requires Kali test.'}
            (out/'local-results.json').write_text(json.dumps(report,indent=2)+'\n')
            print(json.dumps(report,indent=2))
        finally:
            gateway.shutdown();gt.join()
    scada.shutdown();st.join()
