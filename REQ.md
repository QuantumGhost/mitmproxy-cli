我想给 mitmproxy 实现一个扩展，作用是暴露 mitmproxy 的数据给 Agent 读取。

要求：

1. 实现一个扩展，扩展必须支持 mitmproxy tui 和 mitmweb
2. 扩展通过一个 API 暴露接口给 CLI，API 默认使用 unix socket （默认在 $XDG_RUNTIME_DIR/mitmproxy.sock ），可以使用 http （使用 http://$HOST:$PORT 指定），HOST 默认为 localhost，port 默认你自己选一个不容易冲突的地址
3. 实现一个 CLI，CLI 需要以结构化（preferable JSON ）的格式暴露 mitmproxy 的请求响应数据给 Agent。考虑到这里有二进制数据，对应响应可能需要想办法特殊处理一下（web 可以选显示格式，CLI 这里可以考虑单独的指令家输出格式控制来处理）；也可以支持文本输出作为 agent 快速查看的方式。
4. 这里的 CLI 功能必须自发现，同时 CLI 必须是合理设计的界面
5. 必须使用 mitmproxy 测试通过，代码必须达到 90% 测试覆盖率（单元 / 集成），你可以自己在当前目录下创建临时配置目录进行测试，测试的时候可以使用 curl 并指定 mitmproxy 的临时 CA
6. 应该 property typed，不能使用 any / object 绕开类型系统（这点要看 mitmproxy 的类型是否足够，如果上游就没类型可以适当放开）
7. 做完之后提交代码。然后开一个同模型不共享上下文的 agent，
8. 代码内避免使用 dict 作为通用数据结构，你应该进行静态类型建模，使用 dataclass 描述程序内部的数据结构； 使用 pydantic 描述需要序列化 / 反序列化的输入输出
9. 网络连不上就挂代理：`export http_proxy=http://127.0.0.1:1092 https_proxy=http://127.0.0.1:1092`
10. 成熟需求优先考虑引入第三方库，而不是自己造轮子（例如编码检测）
