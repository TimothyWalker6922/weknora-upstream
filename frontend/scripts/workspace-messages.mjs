// Build input for the isolated workspace only. Never edit a generated asset,
// wire identifier, license, user document or the standalone dictionary.
import original from '../src/i18n/locales/zh-CN.ts'

const copy = {
  'newUserGuide.steps.assistant.title': '认识海珠智伴',
  'newUserGuide.steps.assistant.desc': '试着询问当前页面的用法，或请助手整理你有权查看的资料。',
  'newUserGuide.steps.knowledge.desc': '进入知识库，查看可用资料，或在获准的范围内上传文档、网页和常见问题。',
  'newUserGuide.steps.welcome.title': '欢迎使用海珠智伴',
  'auth.firstTime': '首次使用海珠智伴？',
  'auth.registerSubtitle': '请联系单位管理员开通账号',
  'createChat.title': '你好，我是海珠智伴。今天想处理什么工作？',
  'assistant.title': '海珠智伴',
  'assistant.welcomeDesc': '我可以介绍工作台的用法，帮你查找和整理获准使用的资料。',
  'assistant.help.title': '海珠智伴能做什么',
  'assistant.settingsPages.weknoracloud.description': '了解云端模型服务的适用范围。',
  'assistant.settingsPages.weknoracloud.q1': '当前环境支持哪些模型？',
  'assistant.settingsPages.integration-mcpserver.description': '了解服务接入方式和可用工具范围。',
  'assistant.settingsPages.integration-mcpserver.q1': '如何查看已授权的业务工具？',
  'assistant.settingsPages.integration-cli.q1': '当前环境支持命令行客户端吗？',
  'assistant.settingsPages.integration-claw.description': '了解外部技能的接入条件。',
  'assistant.settingsPages.integration-claw.q1': '如何申请接入外部技能？',
  'assistant.starters.formats': '可以上传哪些格式的文档？',
  'assistant.starters.gettingStarted': '第一次使用工作台，应该从哪里开始？',
  'automation.description': '按计划以你的身份执行已授权的任务，结果和待审批事项会通知你。',
  'automation.addHint': '也可以请助手整理任务要求',
  'automation.editor.sections.basic.desc': '请写明任务目标、处理范围和需要协作的角色。',
  'agentStream.hostApproval.titleDenied': '助手请求访问以下目录',
  'kbSettings.parser.engines.weknoracloud.name': '云端解析',
  'kbSettings.parser.engines.weknoracloud.desc': '通过云端服务解析文档',
  'knowledgeEditor.activity.viaAssistant': '经海珠智伴',
  'knowledgeBase.channelIma': 'IMA 知识库',
  'integrations.cli.title': '命令行客户端',
  'integrations.cli.connectDesc': '请按部署方提供的接入说明配置连接，确保连接名称与示例一致。',
  'integrations.cli.mcpDesc': '使用支持 stdio 的客户端。若找不到命令，请在 command 中填写程序的绝对路径。',
  'integrations.claw.title': '知识检索技能',
  'integrations.claw.subtitle': '通过接口导入文档，结合向量与关键词检索知识。',
  'integrations.claw.installCtaHint': '在新标签页查看技能安装说明',
  'integrations.claw.steps.env.desc': '请按部署说明配置服务地址和访问凭据，勿将密钥写入共享示例。',
  'integrations.chrome.subtitle': '配合自建服务，在浏览器侧边栏提问、剪藏网页或记录笔记。',
  'integrations.chrome.steps.port.desc': '使用桌面客户端时，请固定服务端口，避免应用重启后连接中断。',
  'integrations.api.capabilityManageModelsHint': '允许管理模型配置、模型凭据、连通性测试和云端服务凭据。',
  'integrations.api.hmacSecretDesc': '须与服务端保存的密钥一致。仅供后端签发 JWT，禁止作为请求头发送。',
  'datasource.prereqBarText_ima': '查看 IMA OpenAPI 授权指引',
  'datasource.connectorDesc.ima': '同步 IMA 知识库的文档、笔记和文件，暂不支持 AI 会话及视频解析。',
  'datasource.connector.ima': 'IMA 知识库',
  'embedPublish.originsHint': '逐行填写允许嵌入的宿主网站来源，至少填写一项。请勿填写当前服务地址。',
  'embedPublish.webhookUrlPlaceholder': 'https://your-server.example.com/embed-events',
  'embedPublish.webhookUrlDesc': '可选。访客发消息与助手回复完成时，服务会向此 HTTPS 地址提交 message_sent 或 message_received 事件。',
  'envVarSettings.host.description': '个人密钥仅供本机技能使用，不能修改系统部署配置。',
  'envVarSettings.host.nameInvalid': '名称不可用，请避开 PATH 等系统保留名和保留前缀。',
  'envVarSettings.description': '个人密钥仅供技能和沙箱使用，不能修改系统部署配置。',
  'envVarSettings.nameInvalid': '名称不可用，请避开 PATH 等沙箱保留名和保留前缀。',
  'settings.sandbox.dockerHostRisk': '留空或使用 unix:// 将连接本机 Docker 守护进程，权限等同本机 root，仅适合私有化单机。共享主机请改用 Cube 或 E2B。远程 tcp:// 必须填写 TLS 证书目录。',
  'settings.sandbox.weknoraTemplateTitle': '标准模板',
  'settings.sandbox.weknoraDockerImage': '标准镜像',
  'settings.sandbox.weknoraTemplateOverview': '连接集群后自动查找模板，缺少标准模板时自动创建。',
  'settings.sandbox.weknoraTemplateDescription': '包含技能需要的 Python、Node.js、命令行工具、工作目录和非 root 执行用户。',
  'settings.sandbox.standardTemplateProvisioning': '正在集群中创建标准模板，请稍后刷新查看状态。',
  'settings.sandbox.templateUntaggedHint': '构建缺少 default 标签，创建沙箱时无法解析。请在 E2B 删除该模板并刷新以重新构建。',
  'settings.sandbox.weknoraStandardTemplate': '标准模板',
  'settings.sandbox.weknoraDesktopTemplate': '桌面模板',
  'settings.sandbox.replaceStandardTemplateConfirm': '将按当前配置（含 DNS）重建标准模板，新模板就绪前保留仍可启动的旧模板。',
  'settings.sandbox.desktopTemplateProvisioning': '正在集群中创建桌面模板，请稍后刷新查看状态。',
  'settings.sandbox.replaceDesktopTemplateConfirm': '将按当前配置（含 DNS）重建桌面模板，新模板就绪前保留可用的旧桌面模板，标准模板不受影响。',
  'settings.sandbox.cubeDnsServersHelp': '可选。标准模板的 nameserver 须为 IP，留空使用集群默认值。UDP 53 不通时请核对宿主机可用地址，避开 10/8、172.16/12、192.168/16。已有模板需重建后生效。',
  'settings.sandbox.dockerTlsCertPathHelp': '服务主机上存放 ca.pem、cert.pem、key.pem 的目录。使用远程守护进程时必填，由部署方挂载，证书不入库。',
  'settings.sandbox.dockerIdleTtlHelp': '守护进程本身没有空闲超时。服务按此时限回收闲置容器，继续会话时重建。留空按 1800 秒处理。',
  'settings.sandbox.allocationModeUnavailable': '当前部署未开启共用沙箱。请由运维人员核对各实例的分配模式和 Redis 配置。',
  'settings.storage.engineCos': 'COS 对象存储',
  'settings.storage.pathPrefixPlaceholder': '例如 documents/images',
  'settings.storage.prefixPlaceholder': '例如 documents',
  'settings.storage.cosTitle': 'COS 对象存储',
  'settings.storage.cosDesc': '公有云对象存储服务，支持 CDN 加速。',
  'settings.storage.cosSecretIdPlaceholder': '云服务 API 密钥 SecretId',
  'settings.storage.cosSecretKeyPlaceholder': '云服务 API 密钥 SecretKey',
  'settings.storage.cosAppIdPlaceholder': '云服务账号 AppID',
  'settings.weknoraCloud.title': '云端模型服务',
  'settings.weknoraCloud.description': 'APPID 和 APPSECRET 用于云端模型服务和文档解析。',
  'settings.weknoraCloud.expired': '云端服务凭据已失效',
  'settings.weknoraCloud.appIdDesc': '云端应用 ID',
  'settings.weknoraCloud.appSecretDesc': '云端应用密钥',
  'settings.weknoraCloud.usageSteps': '云端模型及文档解析服务须由部署方按批准范围配置，离线环境请使用本地服务。',
  'settings.weknoraCloud.credentialConfigured': '已配置云端服务凭据',
  'settings.weknoraCloud.credentialUnconfigured': '尚未配置云端服务凭据',
  'settings.weknoraCloud.modelHintConfigured': '云端服务凭据已配置。可用模型请参考',
  'settings.weknoraCloud.addModelsDisplayName.chat': '云端对话',
  'settings.weknoraCloud.addModelsDisplayName.embedding': '云端向量化',
  'settings.weknoraCloud.addModelsDisplayName.rerank': '云端重排序',
  'settings.weknoraCloud.addModelsDisplayName.vllm': '云端视觉',
  'settings.weknoraCloud.modelsSection.descReady': '将云端对话、向量检索、重排序和多模态理解模型注册到当前空间。',
  'system.versionDescription': '应用服务版本',
  'system.frontendVersionDescription': '工作台构建版本',
  'system.docreaderVersionDescription': '文档解析服务构建版本',
}

export function workspaceMessages() {
  const messages = structuredClone(original)
  messages.workspace = {
    managed: '由平台管理员统一配置，如需调整请联系管理员。',
    search: '离线工作区不提供公网搜索配置，请使用获准的知识库。',
    listFailed: '暂时无法读取知识库，请稍后重新加载。',
    modelFailed: '当前空间的模型状态暂时无法确认。',
    failed: '暂时无法读取配置，请稍后重试。',
    retry: '重新加载',
  }
  for (const [path, value] of Object.entries(copy)) {
    const parts = path.split('.')
    const key = parts.pop()
    const group = parts.reduce((obj, name) => obj?.[name], messages)
    if (typeof group?.[key] !== 'string') throw Error('Unknown workspace message: ' + path)
    group[key] = value
  }
  // Do not ship documentation for unmounted deployment or publishing panels.
  delete messages.assistant.settingsPages.weknoracloud
  delete messages.kbSettings.parser.engines.weknoracloud
  delete messages.settings.weknoraCloud
  delete messages.integrations.claw
  delete messages.integrations.api
  delete messages.embedPublish.webhookSecretPlaceholder
  for (const name of ['TemplateTitle','DockerImage','DockerImageHint','TemplateOverview',
    'TemplateDescription','StandardTemplate','DesktopTemplate']) {
    delete messages.settings.sandbox['weknora' + name]
  }
  return publicToolLabels(messages)
}

// The test renderer and the workspace build must use identical public keys.
// Call only on a cloned dictionary so the standalone reference is untouched.
export function publicToolLabels(messages) {
  const stream = messages.agentStream
  stream.productDocs = stream.weknoraDocs
  stream.tools.searchProductDocs = stream.tools.searchWeKnoraDocs
  stream.tools.readProductDoc = stream.tools.readWeKnoraDoc
  delete stream.weknoraDocs
  delete stream.tools.searchWeKnoraDocs
  delete stream.tools.readWeKnoraDoc
  return messages
}
