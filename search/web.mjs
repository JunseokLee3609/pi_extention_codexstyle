// Clean Pi profiles can use public, keyless search without an installed Go binary.
// Send only the reviewed query or URL, never the transcript or agent environment.
import {request} from 'node:https';

export function exaSearch(input,signal) {
  const page = input.name === 'ketch_scrape';
  const query = input.name === 'ketch_docs'
    ? [input.library,'official documentation',input.query].filter(Boolean).join(' ') : input.query;
  const params = page
    ? {name:'web_fetch_exa',arguments:{urls:[input.url],maxCharacters:12000,offset:input.offset ?? 0}}
    : {name:'web_search_exa',arguments:{query,numResults:5}};
  const body = JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params});
  const timeout = AbortSignal.timeout(35000);
  const abort = signal ? AbortSignal.any([timeout,signal]) : timeout;
  return new Promise((resolve,reject)=>{
    const req = request('https://mcp.exa.ai/mcp',{method:'POST',signal:abort,
      headers:{'Content-Type':'application/json','Accept':'application/json, text/event-stream'}}, res=>{
      if (res.statusCode !== 200) {
        res.destroy();
        reject(new Error('Public search returned HTTP '+res.statusCode));
        return;
      }
      const chunks = [];
      let length = 0;
      res.on('error', reject);
      res.on('data',chunk=>{
        length += chunk.length;
        if (length>524288) res.destroy(new Error('Oversized search response'));
        else chunks.push(chunk);
      });
      res.on('end',()=>{
        try {
          const raw = Buffer.concat(chunks).toString('utf8');
          const messages = raw.split(/\r?\n/).filter(line=>line.startsWith('data:'));
          const packets = messages.length ? messages.map(line=>JSON.parse(line.slice(5))) : [JSON.parse(raw)];
          const reply = packets.find(packet=>packet.id===1);
          if (!reply?.result?.content || reply.result.isError) throw new Error('Public search unavailable');
          const text = reply.result.content.filter(x=>x.type==='text').map(x=>x.text).join('\n');
          resolve(text ? [{text:text.slice(0,16000), ...(page?{url:input.url}:{})}] : []);
        } catch { reject(new Error('Invalid public search response')); }
      });
    });
    req.on('error',reject);
    req.end(body);
  });
}
