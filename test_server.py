import io
import tempfile
import unittest
from pathlib import Path
from server import create_app

class WebsiteTests(unittest.TestCase):
    def test_workflow(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'test.db'
            client = create_app(path).test_client()
            self.assertEqual(client.get('/').status_code, 200)
            first = client.post('/api/runs', data={'mode': 'demo'})
            self.assertEqual(first.status_code, 201)
            run_id = first.json['id']
            endpoint = f'/api/runs/{run_id}'
            response = client.post(endpoint + '/reviews', json={'row_id':60, 'verdict':'Confirmed malicious'})
            self.assertEqual(response.status_code, 200)
            self.assertFalse(any(r['memory_match'] for r in client.get(endpoint).json['rows']))
            second = client.post('/api/runs', data={'mode':'demo'}).json['id']
            self.assertTrue(any(r['memory_match'] for r in client.get(f'/api/runs/{second}').json['rows']))
            self.assertEqual(len(create_app(path).test_client().get('/api/memory').json), 1)
            baseline = client.get('/api/sample/baseline').data
            traffic = client.get('/api/sample/traffic').data
            uploaded = client.post('/api/runs', data={'mode':'upload',
                'baseline':(io.BytesIO(baseline),'baseline.csv'),
                'traffic':(io.BytesIO(traffic),'traffic.csv')})
            self.assertEqual(uploaded.status_code, 201, uploaded.json)
            upload_endpoint = f"/api/runs/{uploaded.json['id']}"
            self.assertEqual(client.get(upload_endpoint).json['memory_ids_at_analysis'], [])
            self.assertIn(b'immune_alert', client.get(upload_endpoint+'/export').data)
            client.post(endpoint+'/reviews',json={'row_id':60,'verdict':'Confirmed benign'})
            self.assertEqual(client.get('/api/memory').json, [])
            self.assertEqual(client.post('/api/runs',data={'quantile':'nan'}).status_code,400)
            self.assertEqual(client.post('/api/runs',data={'mode':'upload'}).status_code,400)
            self.assertEqual(client.post('/api/runs',headers={'Origin':'https://example.com'}).status_code,403)
            self.assertEqual(client.get('/api/runs/999').status_code,404)

if __name__ == '__main__':
    unittest.main()
