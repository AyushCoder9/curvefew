export const FULL = `#version 300 es
in vec2 p;out vec2 v;void main(){v=p*.5+.5;gl_Position=vec4(p,0,1);}`;

const COMMON = `#version 300 es
precision highp float;
uniform vec2 R;uniform float T,uDusk,uAsp,uRing;
float h11(float n){return fract(sin(n*127.1)*43758.5453);}
float h21(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453);}
float ns(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(h21(i),h21(i+vec2(1,0)),f.x),mix(h21(i+vec2(0,1)),h21(i+vec2(1,1)),f.x),f.y);}
float fbm(vec2 p){float a=.5,s=0.;for(int i=0;i<4;i++){s+=a*ns(p);p=p*2.03+7.1;a*=.5;}return s;}
vec3 sky(vec3 d){float y=max(d.y,0.);
 vec3 top=mix(vec3(.13,.31,.38),vec3(.022,.075,.105),uDusk),mid=mix(vec3(.50,.47,.45),vec3(.07,.19,.235),uDusk),low=mix(vec3(1.05,.60,.33),vec3(.62,.30,.20),uDusk);
 vec3 c=mix(low,mid,smoothstep(0.,.17,y));c=mix(c,top,smoothstep(.10,.62,y));
 float cl=fbm(vec2(d.x*2.4+T*.006,d.y*13.));c+=vec3(.42,.17,.09)*smoothstep(.52,.86,cl)*smoothstep(.36,.03,y)*(1.-.55*uDusk);
 c+=vec3(1.,.48,.2)*.34*exp(-7.*length(vec2(d.x-.10,d.y*2.)))*(1.-.45*uDusk);
 vec2 g=d.xy*95.;float st=step(.985,h21(floor(g)))*smoothstep(.17,.03,length(fract(g)-.5));c+=st*smoothstep(.16,.5,y)*uDusk*(.75+.35*sin(T*1.3+h21(floor(g))*40.));return c;}
`;

/** Sky and the bell. The bell is the solid you get by spinning y² = x³ − 3x + 24 around its axis. */
export const SCENE = `${COMMON}in vec2 v;layout(location=0) out vec4 o;layout(location=1) out vec4 o2;
uniform vec3 uCam,uBell;uniform float uFoc,uSwing,uMetal,uYaw,uEngrave;uniform vec2 uPan;uniform sampler2D uText;
const float K=.40,B=24.,H0=-3.2295,H1=4.12;
float prof(float h){return h*h*h-3.*h+B;}
mat2 rot(float a){float c=cos(a),s=sin(a);return mat2(c,-s,s,c);}
vec3 irid(float x){x=fract(x)*3.;vec3 a=vec3(.30,.80,.70),b=vec3(1.,.86,.64),c=vec3(.98,.52,.40);return x<1.?mix(a,b,smoothstep(0.,1.,x)):x<2.?mix(b,c,smoothstep(1.,2.,x)):mix(c,a,smoothstep(2.,3.,x));}
float F(vec3 q){return dot(q.xz,q.xz)-K*K*prof(-q.y);}
float solid(float h){float t=(h-H0)/(H1-H0);return smoothstep(t-.05,t+.05,uMetal*1.1-.05);}
vec4 bell(vec3 ro,vec3 rd,out float glow){
 float s=uBell.z;vec3 piv=vec3(uBell.xy,0.);
 vec3 o1=ro-piv,d1=rd;o1.xy=rot(uSwing)*o1.xy;d1.xy=rot(uSwing)*d1.xy;o1/=s;o1.y+=3.45;
 float b=dot(o1,d1),c=dot(o1,o1)-31.,disc=b*b-c;glow=exp(-.42*max(0.,sqrt(max(0.,dot(o1,o1)-b*b))-2.1));
 if(disc<0.)return vec4(0);
 float ta=(-H1-o1.y)/d1.y,tb=(-H0-o1.y)/d1.y,t0=max(min(ta,tb),0.),t1=max(ta,tb),q=sqrt(disc);
 t0=max(t0,-b-q);t1=min(t1,-b+q);if(t1<=t0)return vec4(0);
 const int M=44;float dt=(t1-t0)/float(M),t=t0,pf=F(o1+d1*t);vec4 acc=vec4(0);int hits=0;
 for(int i=0;i<M;i++){float u=t+dt,f=F(o1+d1*u);
  if(f*pf<0.){float l=t,r=u,fl=pf;for(int j=0;j<7;j++){float m=.5*(l+r),fm=F(o1+d1*m);if(fm*fl<0.)r=m;else{l=m;fl=fm;}}
   vec3 p=o1+d1*.5*(l+r);float h=-p.y;vec3 n=normalize(vec3(2.*p.x,K*K*(3.*h*h-3.),2.*p.z));bool inside=dot(n,d1)>0.;vec3 nn=inside?-n:n;
   float fr=pow(1.-abs(dot(nn,d1)),2.2),an=atan(p.x,p.z)+uYaw,me=solid(h);
   float words=0.,relief=0.;
   if(uEngrave>0.&&!inside&&h>.75&&h<1.75){vec2 tuv=vec2(fract(an/6.2831853+.5),h-.75);words=textureLod(uText,tuv,1.).r*uEngrave;relief=words-textureLod(uText,tuv+vec2(.0004,-.022),1.).r*uEngrave;}
   float scan=.80+.20*sin(p.y*30.-T*2.2);float grid=smoothstep(.90,1.,abs(sin(an*9.)))*.40+smoothstep(.90,1.,abs(sin(h*2.7+.35)))*.60;
   vec3 ho=irid(.05*h+.62*fr+.07*sin(an*2.+T*.25)+.04)*.95+vec3(.02,.07,.07);
   float al=(.13+1.15*fr+grid*.50)*scan*(inside?.42:1.)+smoothstep(.10,.0,abs(h-H1+.07))+words*.8;
   vec3 r2=reflect(d1,nn),e=sky(normalize(vec3(r2.x*1.6+.5,abs(r2.y)*.7+.10,r2.z)));
   float band=smoothstep(.05,.0,abs(abs(h+1.5)-.24))+smoothstep(.05,.0,abs(abs(h-2.3)-.16))+smoothstep(.04,.0,abs(abs(h-1.25)-.56));
   float pat=smoothstep(.42,.75,fbm(vec2(an*3.,h*2.4)))*.6+.35*smoothstep(.0,-2.2,h);
   vec3 bz=mix(vec3(.86,.55,.28),vec3(.95,.72,.42),fr)*(e*1.5+.10)+vec3(1.,.75,.45)*pow(max(0.,dot(r2,normalize(vec3(-.5,.55,.6)))),9.)*.42;
   bz=mix(bz,vec3(.17,.42,.36)*(e*.9+.22),pat*.55*(1.-.8*smoothstep(.6,.2,abs(h-1.25))*uEngrave));
   bz=mix(bz,bz*.20,words*.88);bz+=vec3(1.,.78,.5)*max(0.,-relief)*.55;bz*=1.-.35*band;if(inside)bz*=.16;
   vec3 rim=vec3(1.,.8,.55)*exp(-pow((( h-H0)/(H1-H0)-uMetal*1.1+.05)*22.,2.))*step(.01,uMetal)*step(uMetal,.99);
   vec3 col=mix(ho*(1.35+.9*uRing),bz,me)+rim*1.6;float A=mix(clamp(al,0.,1.),1.,me);
   acc.rgb+=(1.-acc.a)*col*A;acc.a+=(1.-acc.a)*A;hits++;if(acc.a>.985||hits>3)break;}
  pf=f;t=u;}
 return acc;}
void main(){vec2 q=(v*2.-1.)*vec2(uAsp,1.)+uPan;vec3 rd=normalize(vec3(q.x,q.y,-uFoc));
 vec3 c=sky(rd);
 if(uBell.z>.001){float g;vec4 b=bell(uCam,rd,g);
  c+=irid(.3+.1*rd.y)*vec3(.10,.24,.21)*g*(.16+1.1*uRing)*(1.-.75*uMetal);c=mix(c,b.rgb,b.a);
  float s=uBell.z,cs=uSwing*1.7;vec3 pv=vec3(uBell.xy,0.),dn=vec3(sin(cs),-cos(cs),0.),bl=pv+dn*7.25*s,w0=pv+dn*1.2*s-uCam;
  float bb=dot(rd,dn),dd=dot(rd,w0),ee=dot(dn,w0),de=max(1.-bb*bb,1e-4),sc=clamp((bb*dd-ee)/de,0.,6.*s);float rl=length(cross(rd,w0+dn*sc)),bd=length(cross(rd,bl-uCam));
  vec3 cc=mix(irid(.12)*1.25,vec3(.55,.36,.2),uMetal);float body=max(smoothstep(.075*s,.045*s,rl)*.75,smoothstep(.62*s,.54*s,bd));
  c=mix(c,cc*(.55+.75*smoothstep(.62*s,0.,length(cross(rd,bl-uCam+vec3(-.2,.25,0.)*s)))),body*(1.-mix(.55,1.,uMetal)*b.a));}
 o=vec4(c,1.);o2=o;}`;

export const HOUSE_V = `#version 300 es
in vec3 p;in vec3 n;in vec4 a;in vec4 b;/* a: x,z,w,d  b: h,roof,id,seed */
uniform mat4 M;out vec3 vN,vL,vW;flat out vec4 vB;out vec2 vS;
void main(){vec3 q=p;float roof=step(1.,p.y);vec3 w=vec3(a.x+q.x*a.z*.5,mix(q.y*b.x,b.x+(q.y-1.)*b.y,roof),a.y+q.z*a.w*.5);vN=n;vL=q;vW=w;vB=b;vS=a.zw;gl_Position=M*vec4(w,1.);}`;

export const houseF = (
  n: number,
) => `${COMMON}in vec3 vN,vL,vW;flat in vec4 vB;in vec2 vS;layout(location=0) out vec4 o;layout(location=1) out vec4 o2;
uniform float L[${n}];uniform float Q[${n}];uniform vec3 uCam;uniform float uPick;
void main(){vec3 n=normalize(vN);float sd=vB.w;int id=int(vB.z);
 vec3 wall=mix(vec3(.20,.17,.17),vec3(.33,.22,.17),h11(sd*3.1));wall=mix(wall,vec3(.12,.21,.23),step(.62,h11(sd*7.7)));
 vec3 amb=mix(vec3(.62,.50,.46),vec3(.17,.23,.27),uDusk);float df=max(0.,dot(n,normalize(vec3(.25,.35,-.5))));
 vec3 c=wall*(amb+df*vec3(.7,.35,.2)*(1.-.6*uDusk));bool roof=vL.y>1.0001;if(roof)c=mix(vec3(.17,.085,.07),vec3(.09,.10,.115),h11(sd*5.3))*(amb*1.5);
 vec3 c2;float fog=smoothstep(9.,26.,length(vW-uCam))*.55;vec3 haze=mix(vec3(.62,.40,.30),vec3(.20,.18,.19),uDusk);
 if(id>=0&&abs(n.z)>.5&&!roof){float cols=max(2.,floor(vS.x/.26)),rows=max(2.,floor(vB.x/.34));vec2 g=vec2(vL.x*.5+.5,vL.y)*vec2(cols,rows),f=fract(g),k=floor(g);
  float win=smoothstep(.20,.25,f.x)*smoothstep(.80,.75,f.x)*smoothstep(.20,.26,f.y)*smoothstep(.84,.78,f.y);float cr=1.-.55*smoothstep(.04,.02,abs(f.x-.5))-.35*smoothstep(.035,.015,abs(f.y-.55));
  float fl=.86+.14*sin(T*(1.+h21(k+sd)*2.)+h21(k+sd)*30.);vec3 lamp=mix(vec3(1.5,.82,.30),vec3(1.65,1.05,.52),h21(k+sd*3.))*fl*1.25*cr,off=vec3(.035,.06,.075);
  if(abs(float(id)-uPick)<.5)c+=vec3(.10,.16,.15);
  c2=mix(c,mix(off,lamp,Q[id]),win)+vec3(.55,.24,.07)*Q[id]*.16;c=mix(c,mix(off,lamp,L[id]),win)+vec3(.55,.24,.07)*L[id]*.16;}
 else{if(id<0&&abs(n.z)>.5&&!roof)c*=.62;c2=c;}
 o=vec4(mix(c,haze,fog),1.);o2=vec4(mix(c2,haze,fog),1.);}`;

/** Two brass plates in front of a lamp. Light gets through only where a hole in one meets a hole in the other. */
export const PLATES = `${COMMON}in vec2 v;layout(location=0) out vec4 o;layout(location=1) out vec4 o2;
uniform vec4 uPl;uniform float uShow;uniform vec2 uSway;uniform float uA[20];uniform float uB[20];
float box(vec2 p,vec2 b,float r){vec2 d=abs(p)-b+r;return length(max(d,0.))+min(max(d.x,d.y),0.)-r;}
vec3 brass(vec2 p,float seed,vec3 tint){float g=fbm(vec2(p.x*2.,p.y*46.)+seed)*.5+fbm(p*3.+seed)*.5;return tint*(.32+.62*g+.22*smoothstep(-.8,1.,p.y+p.x*.5));}
/* returns signed distance to the nearest open hole, and its index */
float hole(vec2 p,bool second,out int id){vec2 g=vec2((p.x+.80)/.32+.5,(.62-p.y)/.4133+.5);ivec2 k=ivec2(floor(g));id=-1;if(k.x<0||k.x>4||k.y<0||k.y>3)return 1.;
 int i=k.y*5+k.x;vec2 c=vec2(-.80+.32*float(k.x),.62-.4133*float(k.y));float open=second?uB[i]:uA[i];id=i;return length(p-c)-.105*open+(open<.02?1.:0.);}
void main(){if(uShow<.002){discard;}vec2 q=(v*2.-1.)*vec2(uAsp,1.);vec2 p=(q-uPl.xy)/uPl.z;vec2 p2=(p-uSway)/.94;
 float e1=box(p,vec2(1.02,.88),.09),e2=box(p2,vec2(1.17,1.04),.12);int i1,i2;float h1=hole(p,false,i1),h2=hole(p2,true,i2);float px=1.5/(R.y*.5*uPl.z);
 vec3 lamp=vec3(1.9,1.02,.42)*(.85+.25*fbm(p*4.+T*.7))*(1.15-.35*length(p));
 vec3 back=mix(vec3(.030,.055,.065),lamp,smoothstep(px,-px,h2));
 vec3 b2=brass(p2,9.,vec3(.42,.62,.55))*.55;b2*=1.+.6*smoothstep(.03,.0,abs(h2));float in2=smoothstep(px,-px,e2);
 vec3 c=mix(back,b2,smoothstep(-px,px,h2));vec3 lay=c;
 vec3 b1=brass(p,2.,vec3(.98,.70,.38));b1*=1.+.7*smoothstep(.022,.0,h1)*step(0.,h1);b1*=1.-.5*smoothstep(-.06,.0,e1);b1+=vec3(1.,.8,.5)*.35*smoothstep(.02,.0,abs(e1+.045));
 float in1=smoothstep(px,-px,e1),open1=smoothstep(px,-px,h1);
 vec3 col=mix(b1,lay*in2,open1);float al=in1;
 float halo=0.;for(int k=0;k<20;k++){if(uA[k]>.02&&uB[k]>.02){vec2 c0=vec2(-.80+.32*float(k%5),.62-.4133*float(k/5));halo+=min(uA[k],uB[k])*exp(-9.*length(p-c0));}}
 col+=vec3(.9,.5,.2)*halo*.5*in1;
 float sh=smoothstep(.35,-.1,box(p-vec2(.03,-.05),vec2(1.02,.88),.09))*.6;
 float a2=in2*(1.-in1);vec3 pre=col*al+b2*.8*a2;float cover=max(al+a2,sh*(1.-al-a2));
 o=vec4(pre*uShow,cover*uShow);o2=o;}`;

export const BLUR = `#version 300 es
precision highp float;in vec2 v;layout(location=0) out vec4 o;uniform sampler2D S;uniform vec2 D;uniform float uPre;
void main(){vec3 c=vec3(0);float w[5]=float[](.227,.194,.121,.054,.016);for(int i=-4;i<=4;i++){vec3 s=texture(S,v+D*float(i)).rgb;if(uPre>.5)s=max(s-.72,0.)*1.5;c+=s*w[abs(i)];}o=vec4(c,1.);}`;

/** Water and grading. Below the waterline it samples the second image, which can disagree with the first. */
export const OUT = `${COMMON}in vec2 v;out vec4 o;uniform sampler2D S,G,S2,G2;uniform float uSea,uRx;
void main(){if(v.y>=uSea){vec3 c=texture(S,v).rgb+texture(G,v).rgb*1.15;float vg=smoothstep(1.35,.35,length((v-.5)*vec2(1.05,1.15)));c*=mix(.70,1.,vg);c=c/(1.+.28*c);c=pow(c,vec3(.94));c+=(h21(v*R+T)-.5)*.014;o=vec4(c,1.);return;}
 vec2 u=v;float d=(uSea-v.y)/max(uSea,.001);float z=1./(d+.05);float a=ns(vec2(v.x*uAsp*7.*z*.35,z*9.-T*.5)),b2=ns(vec2(v.x*uAsp*16.*z*.3+T*.2,z*21.+T*.4));
 u.y=uSea+(uSea-v.y)*1.04+(a-.5)*.05*d+(b2-.5)*.018*(d+.2);u.x+=(a-.5)*.022*(d+.25)+(b2-.5)*.012;
 float rr=length(vec2((v.x-uRx)*uAsp,(uSea-v.y)*3.2));u.y+=.012*sin(rr*34.-T*9.)*uRing*exp(-rr*1.2);
 vec3 q=vec3(0);for(int i=-3;i<=3;i++){float fi=float(i);q+=texture(S2,vec2(u.x+fi*.0009,min(u.y+fi*.0052,.999))).rgb;}vec3 c=q/7.+texture(G2,u).rgb*1.15;
 c*=mix(.78,.34,smoothstep(0.,.85,d));c=mix(c,vec3(.020,.075,.095),.30+.34*d);c+=vec3(.5,.28,.14)*smoothstep(.012,.0,uSea-v.y)*.16;
 float vg=smoothstep(1.35,.35,length((v-.5)*vec2(1.05,1.15)));c*=mix(.70,1.,vg);c=c/(1.+.28*c);c=pow(c,vec3(.94));c+=(h21(v*R+T)-.5)*.014;o=vec4(c,1.);}`;

/** Boats, harbour gates and the beams of the year chart. Each carries its own reflection. */
export const SPRITE_V = `#version 300 es
in vec2 p;in vec4 a;in vec4 b;/* a: x,y,z,w  b: h,kind,alpha,tone */
uniform mat4 M;out vec2 q;flat out vec4 vB;flat out float vW,vId;
void main(){q=p;vB=b;vW=a.w;vId=a.x*7.3+a.z;gl_Position=M*vec4(a.x+p.x*a.w,a.y+p.y*b.x,a.z,1.);}`;

export const SPRITE_F = `${COMMON}in vec2 q;flat in vec4 vB;flat in float vW,vId;out vec4 o;
float bx(vec2 p,vec2 b){vec2 d=abs(p)-b;return length(max(d,0.))+min(max(d.x,d.y),0.);}
vec3 tone(float t){return t<.5?vec3(1.,.70,.32):vec3(.42,.92,.78);}
void main(){vec2 p=q;float below=step(p.y,0.);if(below>.5){p.y=-p.y;p.x+=(ns(vec2(p.y*22.,T*1.6+vId))-.5)*.34*p.y;}
 float fade=mix(1.,.42*(1.-p.y),below);vec3 c=vec3(0);float al=0.;vec3 g=vec3(0);vec3 lit=tone(vB.w);
 if(vB.y<.5){/* boat */
  float bob=.02*sin(T*1.7+vId);p.y-=bob;float hull=max(bx(p-vec2(0.,.12),vec2(.62-.35*(.24-p.y),.12)),-p.y);
  float mast=bx(p-vec2(-.02,.52),vec2(.012,.42));float s1=max(max(p.x-.02-.52*(1.-(p.y-.28)/.64),-(p.x-.02)),max(.28-p.y,p.y-.92));float s2=max(max(-p.x-.07-.30*(1.-(p.y-.32)/.5),p.x+.05),max(.32-p.y,p.y-.82));
  float e=.012;float H=smoothstep(e,-e,hull),S=smoothstep(e,-e,min(s1,s2)),Mm=smoothstep(e,-e,mast);
  c=mix(c,vec3(.62,.52,.42)*mix(.45,1.,p.y)*(1.2-.6*uDusk)+lit*.16,S);al=max(al,S*.92);c=mix(c,vec3(.16,.10,.08),Mm);al=max(al,Mm);c=mix(c,vec3(.13,.09,.08)+lit*.10*p.y,H);al=max(al,H);
  float l=length((p-vec2(.40,.33))*vec2(1.,1.));g=lit*(1.4*smoothstep(.05,.02,l)+.55*exp(-9.*l));}
 else if(vB.y<1.5){/* harbour gate */
  float post=min(bx(p-vec2(-.82,.42),vec2(.10,.42)),bx(p-vec2(.82,.42),vec2(.10,.42)));float cap=min(bx(p-vec2(-.82,.88),vec2(.15,.035)),bx(p-vec2(.82,.88),vec2(.15,.035)));
  float D=min(post,cap),P=smoothstep(.01,-.01,D);float br=.8+.2*step(.08,fract(p.y*14.));c=vec3(.20,.17,.16)*br*(1.3-.5*uDusk)+lit*.10;al=P;
  float l=min(length((p-vec2(-.82,.97))*vec2(1.,1.3)),length((p-vec2(.82,.97))*vec2(1.,1.3)));g=lit*(1.5*smoothstep(.06,.03,l)+.6*exp(-7.*l));}
 else{/* one day of traffic */
  float k=smoothstep(1.,.75,abs(p.x));al=0.;g=lit*k*mix(.95,.25,p.y);fade=mix(1.,.30*(1.-p.y),below);}
 o=vec4((c*al+g)*fade*vB.z,al*fade*vB.z);}`;
