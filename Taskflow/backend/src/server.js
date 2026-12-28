const {createApp}=require('./app');
const port=Number(process.env.PORT || 3001);
createApp().listen(port,'127.0.0.1',()=>console.log(`TaskFlow API: http://localhost:${port}`));
