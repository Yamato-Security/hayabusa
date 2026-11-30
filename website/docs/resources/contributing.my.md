# ပံ့ပိုးကူညီခြင်းနှင့် ပံ့ပိုးမှု

## ပံ့ပိုးကူညီခြင်း

ကျွန်ုပ်တို့သည် မည်သည့်ပုံစံဖြင့်မဆို ပံ့ပိုးကူညီမှုကို ကြိုဆိုပါသည်။
Pull request များ၊ rule ဖန်တီးခြင်းနှင့် နမူနာ evtx log များသည် အကောင်းဆုံးဖြစ်သော်လည်း feature request များ၊ bug များကို ကျွန်ုပ်တို့အား အသိပေးခြင်းစသည်တို့ကိုလည်း အလွန်ကြိုဆိုပါသည်။

အနည်းဆုံးအားဖြင့်၊ ကျွန်ုပ်တို့၏ tool ကို သင်နှစ်သက်ပါက ကျေးဇူးပြု၍ GitHub တွင် ကျွန်ုပ်တို့အား star တစ်လုံးပေးပြီး သင့်ပံ့ပိုးမှုကို ပြသပါ။

## ပံ့ပိုးသူ လိုင်စင် သဘောတူညီချက်

Pull request တစ်ခုကို merge မလုပ်မီ ၎င်း၏ ပံ့ပိုးသူများသည် [Hayabusa ပံ့ပိုးသူ လိုင်စင် သဘောတူညီချက်](https://github.com/Yamato-Security/hayabusa/blob/main/CLA.md) (CLA) ကို လက်မှတ်ထိုးရပါမည်။
သင့်လက်ရာ၏ ပိုင်ဆိုင်မှုသည် သင့်ထံတွင်သာ ရှိနေပါသည်။
CLA သည် Zachary Mathis နှင့် Shirofune Security Co., Ltd. တို့အား အခပေး closed-source ထုတ်ဝေမှုများ အပါအဝင် သင်၏ ပံ့ပိုးမှုများကို အသုံးပြုခွင့်နှင့် လိုင်စင်အသစ်ဖြင့် ပြန်လည်ခွင့်ပြုခွင့် ပေးပါသည်။ လက်ခံထားသော ပံ့ပိုးမှုများသည် အခမဲ့ open-source community ထုတ်ဝေမှုတွင်လည်း ဆက်လက်ရရှိနိုင်ပါမည်။
လက်မှတ်ထိုးပုံကို [CONTRIBUTING.md](https://github.com/Yamato-Security/hayabusa/blob/main/CONTRIBUTING.md) တွင် ရှင်းပြထားပါသည်။ Bug အစီရင်ခံခြင်းနှင့် feature တောင်းဆိုခြင်းအတွက် လက်မှတ်မလိုအပ်ပါ။

## Bug တင်ပြခြင်း

သင်တွေ့ရှိသော မည်သည့် bug ကိုမဆို ကျေးဇူးပြု၍ [ဤနေရာတွင်](https://github.com/Yamato-Security/hayabusa/issues/new?assignees=&labels=bug&template=bug_report.md&title=%5Bbug%5D) တင်ပြပါ။
ဤ project ကို လက်ရှိတွင် တက်ကြွစွာ ထိန်းသိမ်းနေပြီး အစီရင်ခံတင်ပြထားသော မည်သည့် bug ကိုမဆို ကျွန်ုပ်တို့ ဝမ်းမြောက်စွာ ပြုပြင်ပေးပါသည်။

Hayabusa rule များနှင့်ပတ်သက်၍ မည်သည့်ပြဿနာ (false positive များ၊ bug များ စသည်) ကိုမဆို သင်တွေ့ရှိပါက ၎င်းတို့ကို hayabusa-rules GitHub issues စာမျက်နှာ [ဤနေရာတွင်](https://github.com/Yamato-Security/hayabusa-rules/issues/new) ကျေးဇူးပြု၍ အစီရင်ခံတင်ပြပါ။

Sigma rule များနှင့်ပတ်သက်၍ မည်သည့်ပြဿနာ (false positive များ၊ bug များ စသည်) ကိုမဆို သင်တွေ့ရှိပါက ၎င်းတို့ကို upstream SigmaHQ GitHub issues စာမျက်နှာ [ဤနေရာတွင်](https://github.com/SigmaHQ/sigma/issues) ကျေးဇူးပြု၍ အစီရင်ခံတင်ပြပါ။

## License

Hayabusa ကို [AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) အောက်တွင် ထုတ်ဝေထားပြီး rule အားလုံးကို [Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/sigma/blob/master/LICENSE.Detection.Rules.md) အောက်တွင် ထုတ်ဝေထားပါသည်။
သင်သည် Hayabusa ကို အတွင်းပိုင်းအသုံးပြုမှု၊ SaaS ဖြေရှင်းချက်များ၊ consulting လုပ်ငန်းများ စသည်တို့အတွက် လွတ်လပ်စွာ အသုံးပြုနိုင်ပါသည်။
သို့သော်၊ သင်သည် Hayabusa ကို SaaS ဖြေရှင်းချက်အမျိုးအစားတစ်ခုတွင် အသုံးပြုပြီး ၎င်းကို တိုးတက်အောင်ပြုလုပ်ပါက၊ ထိုတိုးတက်မှုများကို open-source ပြုလုပ်ပြီး project သို့ ပြန်လည်ပေးအပ်ရန် ကျွန်ုပ်တို့ တောင်းဆိုပါသည်။

Hayabusa သည် [https://www.maxmind.com](https://www.maxmind.com) မှ ရရှိနိုင်သော MaxMind မှ ဖန်တီးထားသည့် GeoLite2 ဒေတာကို အသုံးပြုပါသည်။

## Twitter

Twitter ရှိ [@SecurityYamato](https://twitter.com/SecurityYamato) တွင် ကျွန်ုပ်တို့အား follow လုပ်ခြင်းဖြင့် Hayabusa အကြောင်း နောက်ဆုံးသတင်းများ၊ rule အပ်ဒိတ်များ၊ အခြား Yamato Security tool များ စသည်တို့ကို သင်လက်ခံရရှိနိုင်ပါသည်။
