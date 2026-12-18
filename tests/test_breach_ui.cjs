// Offline UI logic tests using a minimal DOM stub (not a browser layout test).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
class Element {
  constructor(tag='div') {
    this.tagName=tag.toUpperCase(); this.children=[]; this.hidden=false; this.disabled=false;
    this.checked=false; this.style={}; this.dataset={}; this._text=''; this.handlers={};
    this.classes=new Set();
    this.classList={add:(c)=>this.classes.add(c),remove:(c)=>this.classes.delete(c),toggle:(c,on)=>on?this.classes.add(c):this.classes.delete(c)};
  }
  set textContent(v){this._text=String(v);this.children=[];}
  get textContent(){return this._text+this.children.map(c=>c.textContent).join('');}
  set innerHTML(v){this._html=v;this.children=[];}
  get innerHTML(){return this._html??this._text;}
  before(){}
  after(){}
  appendChild(child){this.children.push(child);return child;}
  replaceChildren(...children){this.children=children;this._text='';}
  addEventListener(type,fn){this.handlers[type]=fn;}
}
const ids = new Map();
const get = id=>{if(!ids.has(id)) ids.set(id,new Element());return ids.get(id);};
const context = vm.createContext({
  document:{getElementById:get,createElement:tag=>new Element(tag),querySelectorAll:()=>[],addEventListener:()=>{}},
  localStorage:{getItem:()=>'[]'},URL,console
});
const src=fs.readFileSync(path.join(__dirname,'../static/js/main.js'),'utf8');
vm.runInContext(src,context);
const message={type:'breaches',provider:'LeakCheck',found:132,fields:['Password','Date of birth'],items:[
  {name:'Example.com',url:'https://example.com/',date:'2024-06'},
  {name:'Unknown source',date:''},
  {name:'Bad URL',url:'javascript:alert(1)',date:''},
  ...Array.from({length:15},(_,i)=>({name:'Source '+i,date:'2020-01'}))
]};
context.message=message;
vm.runInContext('setBreaches(message)',context);
assert.equal(get('breachRecordCount').textContent,'132');
assert.equal(get('breachSourceCount').textContent,'18');
assert.equal(get('breachRows').children.length,10);
assert.equal(get('breachRows').children[0].children[0].children[0].href,'https://example.com/');
assert.equal(get('breachRows').children[0].children[1].textContent,'Jun 2024');
assert.equal(get('breachRows').children[1].children[1].textContent,'Date not reported');
assert.equal(get('breachRows').children[2].children[0].children[0].tagName,'STRONG');
assert.equal(get('breachFields').children.length,2);
assert.equal(get('breachFields').children[0].textContent,'Password');
get('breachNext').handlers.click();
assert.equal(get('breachRows').children.length,8);
assert.equal(get('breachPage').textContent,'Page 2 of 2');
get('breachPrev').handlers.click();
assert.equal(get('breachRows').children.length,10);
vm.runInContext("setBreaches({type:'breaches',provider:'LeakCheck',found:0,items:[],fields:[]})",context);
assert.equal(get('breachTitle').textContent,'No known breaches found');
assert.equal(get('breachExposure').hidden,true);
assert.equal(get('breachTableWrap').hidden,true);
vm.runInContext("setBreaches({type:'breaches',provider:'LeakCheck',found:null,items:[],error:'Temporary failure'})",context);
assert.equal(get('breachTitle').textContent,'Breach check unavailable');
assert.equal(get('breachTableWrap').hidden,true);
vm.runInContext("setBreaches({type:'breaches',items:[{name:'Example',domain:'example.com',date:'2023',data:'Email'}]})",context);
assert.equal(get('breachSource').textContent,'XposedOrNot');
assert.equal(get('breachRows').children[0].children.length,4);
assert.equal(get('breachExposure').hidden,true);
assert.equal(get('breachResource').classes.has('phone-breach'),false);
console.log('UI logic passed: counts, category chips, dates, safe links, pagination, empty/error and email states.');
