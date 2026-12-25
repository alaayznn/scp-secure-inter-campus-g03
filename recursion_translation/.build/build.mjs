import fs from 'node:fs/promises';
import path from 'node:path';
import {Presentation, PresentationFile} from 'file:///C:/Users/alaay/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/@oai/artifact-tool/dist/artifact_tool.mjs';

const root='D:/SCP project/recursion_translation';
const translations=JSON.parse(await fs.readFile(path.join(root,'blocks.json'),'utf8'));
const p=Presentation.create({slideSize:{width:960,height:1440}});
for(let n=1;n<=19;n++){
  const s=p.slides.add();
  s.background.fill='#FFFFFF';
  const bytes=await fs.readFile(path.join(root,'source',`Slide${n}.PNG`));
  s.images.add({blob:bytes,contentType:'image/png',position:{left:0,top:0,width:960,height:720},alt:`Original slide ${n}`,fit:'contain'});
  const tr=translations[n];
  if(!tr)continue;
  const title=s.shapes.add({name:'Arabic title',geometry:'textbox',position:{left:60,top:756,width:840,height:70},fill:'none',line:{fill:'none',width:0}});
  title.text='\u200f'+tr.title;
  title.text.style={typeface:'Arial',fontSize:32,bold:true,color:'#785F55',alignment:'right',verticalAlignment:'top',insets:0};
  let y=842;
  for(const [i,block] of tr.blocks.entries()){
    const h=Math.max(36,Math.ceil(block.ar.length/62)*32+8);
    const body=s.shapes.add({name:'Arabic translation '+i,geometry:'textbox',position:{left:60,top:y,width:840,height:h},fill:'none',line:{fill:'none',width:0}});
    body.text='\u200f'+block.ar;
    body.text.style={typeface:'Arial',fontSize:26,color:'#111111',alignment:'right',verticalAlignment:'top',insets:0,autoFit:'none'};
    y+=h+8;
    if(block.math.length){
      const mh=block.math.length*32+4;
      const math=s.shapes.add({name:'Original mathematical notation '+i,geometry:'textbox',position:{left:60,top:y,width:840,height:mh},fill:'none',line:{fill:'none',width:0}});
      math.text=block.math.join('\n');
      math.text.style={typeface:'Arial',fontSize:25,color:'#111111',alignment:'left',verticalAlignment:'top',insets:0,autoFit:'none'};
      y+=mh+10;
    }
  }
  console.log('slide',n,'lastY',y);
}
const out=path.join(root,'.build','candidate.pptx');
await (await PresentationFile.exportPptx(p)).save(out);
console.log(out);
