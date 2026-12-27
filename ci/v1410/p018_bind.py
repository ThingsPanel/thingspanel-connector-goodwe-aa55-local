#!/usr/bin/env python3
from lab_api import *
admin,tenant=init()
catalog=api('GET','/api/v1/plugin/catalog',admin)
installation=next(e['installation'] for e in catalog if e['id']=='goodwe-aa55-local')
assert installation['state']=='enabled','must be enabled'
plugin=api('GET','/api/v1/service/plugin/info',tenant,query={'service_identifier':'goodwe-aa55-local'})
plugin_id=plugin.get('id')
assert plugin_id
form=api('GET','/api/v1/service/access/voucher/form',tenant,query={'service_plugin_id':plugin_id})
assert 'profile' in json.dumps(form) and 'battery' in json.dumps(form)
state={}
model=json.loads((pathlib.Path(__file__).resolve().parents[2]/'examples/thing-model.json').read_text())
for profile,usage,values in [
    ('dt','pv',{"pv_power_w":12470,"pv_energy_kwh":29984.4}),
    ('es','all',{"pv_power_w":1500,"grid_power_w":-320,"battery_power_w":-200,"battery_soc_pct":68}),
    ('et','all',{"pv_power_w":831,"pv_valid_channels":2,"pv_energy_kwh":6085.3,"grid_power_w":-5403,"grid_import_energy_kwh":123.5,"battery_power_w":-2512,"battery_discharge_energy_kwh":123.4,"battery_soc_pct":95})]:
    task='P018-'+profile
    cfg={"profile":profile,"usage":usage,"host":"172.31.219.240","interval_seconds":2,"timeout_seconds":2}
    voucher=json.dumps(cfg,separators=(',',':'))
    name='TP819-LAB-'+task
    access=api('POST','/api/v1/service/access',tenant,{'name':name,'service_plugin_id':plugin_id,'voucher':voucher},headers={'Idempotency-Key':'tp819-lab-'+task+'-access'})
    assert access.get('id')
    records=api('GET','/api/v1/service/access/device/list',tenant,query={'voucher':voucher,'page':1,'page_size':10}).get('list',[])
    assert len(records)==1
    device=records[0]
    protocol=json.loads(device['protocol_config'])
    assert device['device_number']==protocol['device_number']==protocol['remote_id'] and not device.get('is_bind',False)
    assert set(protocol)=={'remote_id','device_number'}
    template=api('POST','/api/v1/device/template',tenant,{'name':name,'description':'Synthetic GoodWe WiFi inverter UDP fixture only'})
    if isinstance(template,dict) and template.get('id'):tid=template['id']
    else:
        hits=[x for x in api('GET','/api/v1/device/template',tenant,query={'name':name,'page':1,'page_size':10})['list'] if x.get('name')==name]
        assert len(hits)==1;tid=hits[0]['id']
    for field in model['telemetry']:
        field=dict(field);field['device_template_id']=tid
        api('POST','/api/v1/device/model/telemetry',tenant,field)
    c=api('POST','/api/v1/device_config',tenant,{'name':name+'-config','device_type':'1','protocol_type':'MQTT','device_conn_type':'B','device_template_id':tid})
    assert c.get('id')
    created=api('POST','/api/v1/device/service/access/batch',tenant,{'service_access_id':access['id'],'device_list':[{'device_name':name,'device_number':device['device_number'],'device_config_id':c['id'],'protocol_config':device['protocol_config']}]})
    if isinstance(created,list) and len(created)==1:d=created[0]
    else:
        hits=[x for x in api('GET','/api/v1/device/list',tenant,query={'name':name,'page':1,'page_size':10})['list'] if x.get('name')==name]
        assert len(hits)==1;d=hits[0]
    assert d.get('id')
    state[task]={'voucher':voucher,'device_id':d['id'],'device_number':device['device_number'],'expected':values}
    print(task,'actual discovery & bind complete')
assert len({v['device_number'] for v in state.values()})==3
assert len({v['device_id'] for v in state.values()})==3
save_private('p018-bound-ids.json',state)
