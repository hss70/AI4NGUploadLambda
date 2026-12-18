using Amazon.Lambda.APIGatewayEvents;
using Amazon.Lambda.TestUtilities;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading.Tasks;
using Xunit;

namespace AI4NGUploadLambda.Tests;

public class BathUploadTests
{
    [Theory]
    [InlineData("", "session", "Missing 'fileName'")]
    [InlineData("test.zip", "", "Missing 'saveLocation'")]
    [InlineData("test.zip", "session", "Username not found in JWT claims")]
    public async Task RejectsIncompleteUpload(string fileName, string folder, string reason)
    {
        var request = new APIGatewayProxyRequest
        {
            Headers = new Dictionary<string, string>(),
            QueryStringParameters = new Dictionary<string, string>
            {
                ["fileName"] = fileName, ["saveLocation"] = folder
            }
        };
        var response = await new Function().FunctionHandler(request, new TestLambdaContext());
        Assert.Equal(400, response.StatusCode);
        using var body = JsonDocument.Parse(response.Body);
        Assert.Equal(reason, body.RootElement.GetProperty("error").GetString());
        Assert.False(body.RootElement.TryGetProperty("presigned_url", out _));
    }
}
